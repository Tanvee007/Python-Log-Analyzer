import csv

file = open("sample_logs.txt", "r")

failed_ips = {}
alerts = []

for line in file:
    ip = line.split("IP=")[1].strip()

    if "FAILED_LOGIN" in line:
        failed_ips[ip] = failed_ips.get(ip, 0) + 1

    elif "SUCCESS_LOGIN" in line:
        if failed_ips.get(ip, 0) >= 3:
            alerts.append({
                "IP Address": ip,
                "Failed Attempts": failed_ips[ip],
                "Alert": "Suspicious Successful Login"
            })

file.close()

with open("security_report.csv", "w", newline="") as report:
    writer = csv.DictWriter(
        report,
        fieldnames=["IP Address", "Failed Attempts", "Alert"]
    )

    writer.writeheader()
    writer.writerows(alerts)

print("Security report generated successfully!")