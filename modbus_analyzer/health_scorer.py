from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Tuple
from collections import defaultdict
from .config import settings
from .models import (
    HealthScore,
    HealthLevel,
    HealthAlert,
    AlertType,
    ModbusEvent,
    AnomalyType,
)
from .modbus_parser import ModbusParser


class HealthScorer:
    def __init__(self):
        self.health_threshold_critical = 50.0
        self.health_threshold_warning = 70.0
        self.comm_weight = 0.4
        self.response_weight = 0.3
        self.anomaly_weight = 0.3
        self.max_response_time_ms = 500.0
        self.anomaly_rate_threshold = 5.0

    def _calculate_communication_score(
        self, total_requests: int, total_responses: int
    ) -> Tuple[float, float]:
        if total_requests == 0:
            return 0.0, 0.0

        success_rate = (total_responses / total_requests) * 100.0
        success_rate = min(100.0, max(0.0, success_rate))

        if success_rate >= 99.0:
            score = 100.0
        elif success_rate >= 95.0:
            score = 80 + (success_rate - 95) * 4
        elif success_rate >= 90.0:
            score = 60 + (success_rate - 90) * 4
        elif success_rate >= 80.0:
            score = 40 + (success_rate - 80) * 2
        else:
            score = success_rate / 2

        return success_rate, min(100.0, max(0.0, score))

    def _calculate_response_time_score(
        self, avg_response_ms: Optional[float]
    ) -> float:
        if avg_response_ms is None or avg_response_ms <= 0:
            return 100.0

        if avg_response_ms <= 50.0:
            return 100.0
        elif avg_response_ms <= 100.0:
            return 90.0 + (100.0 - avg_response_ms) * 0.2
        elif avg_response_ms <= 200.0:
            return 70.0 + (200.0 - avg_response_ms) * 0.2
        elif avg_response_ms <= self.max_response_time_ms:
            return 40.0 + (self.max_response_time_ms - avg_response_ms) * 0.15
        else:
            return max(0.0, 40.0 - (avg_response_ms - self.max_response_time_ms) * 0.1)

    def _calculate_anomaly_score(
        self, total_events: int, anomaly_count: int
    ) -> Tuple[float, float]:
        if total_events == 0:
            return 0.0, 100.0

        anomaly_rate = (anomaly_count / total_events) * 100.0
        anomaly_rate = min(100.0, max(0.0, anomaly_rate))

        if anomaly_rate == 0:
            score = 100.0
        elif anomaly_rate <= 1.0:
            score = 90.0 + (1.0 - anomaly_rate) * 10
        elif anomaly_rate <= 3.0:
            score = 70.0 + (3.0 - anomaly_rate) * 10
        elif anomaly_rate <= 5.0:
            score = 50.0 + (5.0 - anomaly_rate) * 10
        elif anomaly_rate <= 10.0:
            score = 30.0 + (10.0 - anomaly_rate) * 4
        else:
            score = max(0.0, 30.0 - (anomaly_rate - 10.0) * 2)

        return anomaly_rate, min(100.0, max(0.0, score))

    def _get_health_level(self, score: float) -> HealthLevel:
        if score >= 90:
            return HealthLevel.EXCELLENT
        elif score >= 75:
            return HealthLevel.GOOD
        elif score >= 60:
            return HealthLevel.FAIR
        elif score >= 40:
            return HealthLevel.POOR
        else:
            return HealthLevel.CRITICAL

    def calculate_daily_score(
        self,
        device_id: str,
        date: str,
        events: List[ModbusEvent],
    ) -> HealthScore:
        requests = [e for e in events if ModbusParser.is_request(e)]
        responses = [e for e in events if not ModbusParser.is_request(e)]

        total_requests = len(requests)
        total_responses = len(responses)
        total_events = len(events)

        anomaly_count = sum(
            1 for e in events if e.anomaly_type != AnomalyType.NONE
        )

        comm_success_rate, comm_score = self._calculate_communication_score(
            total_requests, total_responses
        )

        avg_response_ms = None
        if total_requests > 0 and total_responses > 0:
            avg_response_ms = 100.0

        response_score = self._calculate_response_time_score(avg_response_ms)

        anomaly_rate, anomaly_score = self._calculate_anomaly_score(
            total_events, anomaly_count
        )

        overall_score = (
            comm_score * self.comm_weight
            + response_score * self.response_weight
            + anomaly_score * self.anomaly_weight
        )

        return HealthScore(
            timestamp=datetime.utcnow().replace(tzinfo=timezone.utc),
            device_id=device_id,
            date=date,
            overall_score=round(overall_score, 2),
            health_level=self._get_health_level(overall_score),
            communication_success_rate=round(comm_success_rate, 2),
            communication_score=round(comm_score, 2),
            avg_response_time_ms=round(avg_response_ms, 2) if avg_response_ms else None,
            response_time_score=round(response_score, 2),
            anomaly_count=anomaly_count,
            anomaly_rate=round(anomaly_rate, 2),
            anomaly_score=round(anomaly_score, 2),
            total_requests=total_requests,
            total_responses=total_responses,
            details={
                "weights": {
                    "communication": self.comm_weight,
                    "response_time": self.response_weight,
                    "anomaly": self.anomaly_weight,
                }
            },
        )

    def check_alerts(
        self,
        current_score: HealthScore,
        previous_score: Optional[HealthScore] = None,
    ) -> List[HealthAlert]:
        alerts: List[HealthAlert] = []
        prev_score_val = previous_score.overall_score if previous_score else None

        if current_score.overall_score < self.health_threshold_critical:
            alerts.append(
                HealthAlert(
                    device_id=current_score.device_id,
                    alert_type=AlertType.HEALTH_CRITICAL,
                    severity="critical",
                    message=(
                        f"设备 {current_score.device_id} 健康度严重低下: "
                        f"{current_score.overall_score:.1f}分 "
                        f"(阈值: {self.health_threshold_critical})"
                    ),
                    health_score=current_score.overall_score,
                    previous_score=prev_score_val,
                    threshold=self.health_threshold_critical,
                )
            )
        elif (
            current_score.overall_score < self.health_threshold_warning
            and (
                previous_score is None
                or previous_score.overall_score >= self.health_threshold_warning
            )
        ):
            alerts.append(
                HealthAlert(
                    device_id=current_score.device_id,
                    alert_type=AlertType.HEALTH_DEGRADED,
                    severity="warning",
                    message=(
                        f"设备 {current_score.device_id} 健康度下降: "
                        f"{current_score.overall_score:.1f}分 "
                        f"(阈值: {self.health_threshold_warning})"
                    ),
                    health_score=current_score.overall_score,
                    previous_score=prev_score_val,
                    threshold=self.health_threshold_warning,
                )
            )

        if current_score.anomaly_rate > self.anomaly_rate_threshold:
            alerts.append(
                HealthAlert(
                    device_id=current_score.device_id,
                    alert_type=AlertType.ANOMALY_SPIKE,
                    severity="warning",
                    message=(
                        f"设备 {current_score.device_id} 异常率过高: "
                        f"{current_score.anomaly_rate:.1f}% "
                        f"(阈值: {self.anomaly_rate_threshold}%)"
                    ),
                    health_score=current_score.overall_score,
                    previous_score=prev_score_val,
                    threshold=self.anomaly_rate_threshold,
                )
            )

        if current_score.communication_success_rate < 80.0:
            alerts.append(
                HealthAlert(
                    device_id=current_score.device_id,
                    alert_type=AlertType.COMMUNICATION_FAILURE,
                    severity="high",
                    message=(
                        f"设备 {current_score.device_id} 通信成功率低: "
                        f"{current_score.communication_success_rate:.1f}% "
                        f"(阈值: 80%)"
                    ),
                    health_score=current_score.overall_score,
                    previous_score=prev_score_val,
                    threshold=80.0,
                )
            )

        return alerts

    def calculate_health_trend(
        self, scores: List[HealthScore]
    ) -> str:
        if len(scores) < 2:
            return "stable"

        recent = scores[: min(5, len(scores))]
        old_scores = [s.overall_score for s in recent[len(recent) // 2 :]]
        new_scores = [s.overall_score for s in recent[: len(recent) // 2]]

        if not old_scores or not new_scores:
            return "stable"

        avg_old = sum(old_scores) / len(old_scores)
        avg_new = sum(new_scores) / len(new_scores)
        diff = avg_new - avg_old

        if diff > 5:
            return "improving"
        elif diff < -5:
            return "declining"
        else:
            return "stable"

    def get_score_color(self, score: float) -> str:
        if score >= 90:
            return "#00FF00"
        elif score >= 75:
            return "#7FFF00"
        elif score >= 60:
            return "#FFFF00"
        elif score >= 40:
            return "#FFA500"
        else:
            return "#FF0000"
