async def block_ip(ip: str, **_):
    return {"blocked": True, "ip": ip, "note": "simulated"}

async def disable_user(user: str, **_):
    return {"disabled": True, "user": user, "note": "simulated"}

async def close_case(reason: str = "", **_):
    return {"closed": True, "reason": reason}
