from app.actions import enrich, respond, notify

ACTIONS = {
    "enrich_ip": enrich.enrich_ip,
    "block_ip": respond.block_ip,
    "disable_user": respond.disable_user,
    "close_case": respond.close_case,
    "notify_slack": notify.notify_slack,
}
