import influxdb_client
import pandas as pd
import os

# 1. Connection settings
url = os.environ.get("INFLUX_URL", "http://localhost:8086")
token = os.environ.get("INFLUX_TOKEN", "super-secret-token")
org = os.environ.get("INFLUX_ORG", "ips-project")
bucket = os.environ.get("INFLUX_BUCKET", "falco")

print("Connecting to InfluxDB...")
client = influxdb_client.InfluxDBClient(url=url, token=token, org=org)
query_api = client.query_api()

# 2. Flux Query with Pivot (turns time-series data into a flat table)
query = f'''
    from(bucket:"{bucket}") 
    |> range(start: -1h) 
    |> pivot(rowKey:["_time"], columnKey:["_field"], valueColumn:"_value")
'''

print("Fetching data and building Pandas DataFrame...")
# query_data_frame returns a list of dataframes or a single dataframe
result = query_api.query_data_frame(query, org=org)

# Handle the result to ensure we have a single DataFrame
if isinstance(result, list):
    if len(result) > 0:
        df = pd.concat(result, ignore_index=True)
    else:
        df = pd.DataFrame()
else:
    df = result

# 3. Clean and display the data
if not df.empty:
    # Filter only the columns we actually care about for Machine Learning
    columns_to_keep = ['_time', 'priority', 'rule', 'container.id', 'evt.type']
    
    # Only keep columns that actually exist in the dataframe to avoid errors
    existing_columns = [col for col in columns_to_keep if col in df.columns]
    df = df[existing_columns]
    
    # Sort by time so it's in chronological order
    df = df.sort_values(by='_time')
    
    print("\n--- ML Dataset Preview ---")
    print(df.head(10).to_string())
    
    # Save it to a CSV file relative to this script's directory
    script_dir = os.path.dirname(os.path.abspath(__file__))
    output_path = os.path.join(script_dir, "raw_features.csv")
    df.to_csv(output_path, index=False)
    print(f"\nDataset successfully saved to {output_path}!")
else:
    print("No data found in the last hour. Run your hacker command in Kubernetes again!")

client.close()