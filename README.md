# AI Security Analytics (base version)

Finds suspicious events in security logs using simple rules and an Isolation Forest model.

## Run
    pip install -r requirements.txt
    streamlit run app.py

## Files
- `analytics.py`: sample data, detection rules and ML model
- `app.py`: dashboard
- `requirements.txt`: dependencies

## CSV format
    timestamp,user,ip,action,status,bytes_sent
    2026-12-01 09:15:00,asha,10.0.0.10,login,success,1200

`status` is `success` or `failed`.

## Limitations
The sample data is synthetic and the rule thresholds are examples. The model is
fitted on the file being analyzed, so tune and validate it on real logs before relying on it.
