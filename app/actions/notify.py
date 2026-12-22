import httpx
from app.config import settings

async def notify_slack(message: str, **_):
    if not settings.SLACK_WEBHOOK_URL:
        return {"notified": False, "reason": "no webhook"}
    try:
        httpx.post(settings.SLACK_WEBHOOK_URL, json={"text": message}, timeout=10)
        return {"notified": True}
    except Exception as e:
        return {"notified": False, "error": str(e)}
