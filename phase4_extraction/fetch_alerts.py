import influxdb_client

import os

# 1. Define your connection parameters
url = os.environ.get("INFLUX_URL", "http://localhost:8086")
token = os.environ.get("INFLUX_TOKEN", "super-secret-token")
org = os.environ.get("INFLUX_ORG", "ips-project")
bucket = os.environ.get("INFLUX_BUCKET", "falco")

# 2. Initialize the client
print("Connecting to InfluxDB...")
client = influxdb_client.InfluxDBClient(url=url, token=token, org=org)
query_api = client.query_api()

# 3. Write the Flux query (Grab the last 1 hour of data)
query = f'from(bucket:"{bucket}") |> range(start: -1h)'

# 4. Execute the query
print("Fetching security events...\n")
tables = query_api.query(query, org=org)

# 5. Parse and print the results
event_count = 0
for table in tables:
    for record in table.records:
        event_count += 1
        time = record.get_time().strftime("%Y-%m-%d %H:%M:%S")
        alert = record.get_value()
        
        # We filter for the actual Falco alert text
        if isinstance(alert, str) and ("Notice" in alert or "Warning" in alert):
            print(f"[{time}] ALERT: {alert[:100]}...") # Truncating for readability

print(f"\nTotal records processed: {event_count}")
client.close()