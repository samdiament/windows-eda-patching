rm .qualys_sent_state.json

python3 ./qualys_export_to_eda.py --input ~/Downloads/Scan_Report_Demo_Report_2_redha3sd3_20261202.csv --webhook-url https://aap.samboxaws.org:443/eda-event-streams/api/eda/v1/external_event_stream/9df6e945-7b83-4857-8eaa-c0290e7696be/post/ --token UvEVdEEwrbx9MAbFUjYa --min-severity 2 --target-host win2022-01.samboxaws.org
