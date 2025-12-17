import re

def extract_ip_addresses(text):
    return re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
