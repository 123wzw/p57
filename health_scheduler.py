from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from datetime import datetime, timedelta, timezone
from typing import Optional
import logging

from modbus_analyzer.config import settings
from modbus_analyzer.influxdb_client import InfluxDBStorage
from modbus_analyzer.health_scorer import HealthScorer

logger = logging.getLogger(__name__)


class HealthScoreScheduler:
    def __init__(self):
        self.scheduler: Optional[BackgroundScheduler] = None
        self.storage = InfluxDBStorage()
        self.scorer = HealthScorer()

    def _calculate_daily_scores(self):
        try:
            yesterday = datetime.now() - timedelta(days=1)
            date = yesterday.strftime("%Y-%m-%d")

            logger.info(f"Starting daily health score calculation for {date}")

            devices_response = self.storage.get_devices()
            if not devices_response.devices:
                logger.info("No devices found, skipping health score calculation")
                return

            calculated = 0
            total_alerts = 0

            for device in devices_response.devices:
                try:
                    events = self.storage.get_device_events_for_date(
                        device.device_id, date
                    )
                    if events:
                        score = self.scorer.calculate_daily_score(
                            device.device_id, date, events
                        )
                        previous_score = self.storage.get_latest_health_score(
                            device.device_id
                        )
                        alerts = self.scorer.check_alerts(score, previous_score)

                        self.storage.write_health_score(score)
                        if alerts:
                            self.storage.write_health_alerts(alerts)
                            total_alerts += len(alerts)

                        calculated += 1
                        logger.info(
                            f"Device {device.device_id}: {score.overall_score:.1f} "
                            f"({score.health_level.value}) - {len(alerts)} alerts"
                        )
                except Exception as e:
                    logger.error(f"Error calculating health score for {device.device_id}: {e}")

            logger.info(
                f"Daily health score calculation complete: "
                f"{calculated}/{len(devices_response.devices)} devices, "
                f"{total_alerts} alerts generated"
            )

        except Exception as e:
            logger.error(f"Error in daily health score calculation: {e}")

    def start(self):
        if self.scheduler is not None:
            logger.warning("Scheduler is already running")
            return

        self.scheduler = BackgroundScheduler(
            timezone="Asia/Shanghai"
        )

        self.scheduler.add_job(
            self._calculate_daily_scores,
            trigger=CronTrigger(hour=2, minute=0),
            id="daily_health_score_calculation",
            name="Daily Health Score Calculation",
            replace_existing=True,
        )

        self.scheduler.start()
        logger.info("Health score scheduler started (runs daily at 02:00)")

    def stop(self):
        if self.scheduler is not None:
            self.scheduler.shutdown()
            self.scheduler = None
            logger.info("Health score scheduler stopped")

    def run_now(self):
        logger.info("Running health score calculation immediately")
        self._calculate_daily_scores()
