# Cloud detections

Rules live in `detections/sigma/cloud/` (AWS CloudTrail). To test them:

1. Create a free-tier AWS account and **set a billing alarm first**.
2. Enable a CloudTrail trail writing to an S3 bucket.
3. Ingest into Elastic: Filebeat `aws` module (S3 input) or the Elastic AWS CloudTrail integration.
4. Generate test events in a sandbox account: root console login, `aws iam create-access-key`, `aws cloudtrail stop-logging`.
5. Confirm the events appear in Kibana, then write the matching Lucene/KQL query and record the result in `docs/lessons-learned.md`.

Cost warning: keep the data volume tiny, delete the trail and bucket after testing.
Alternative: Microsoft Entra ID sign-in logs (free tenant) with equivalent rules.
