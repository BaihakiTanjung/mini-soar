from app.schemas import AlertIn

def normalize(alert: AlertIn) -> dict:
    return {
        "source": alert.source,
        "severity": alert.severity.lower(),
        "type": alert.type.lower(),
        "src_ip": alert.src_ip,
        "user": alert.user,
        "raw": alert.raw or {},
    }
