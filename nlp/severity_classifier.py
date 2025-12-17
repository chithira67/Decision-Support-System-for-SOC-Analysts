def classify_log(log):
    if "failed login" in log.lower():
        return "auth_failure"
    return "normal"
