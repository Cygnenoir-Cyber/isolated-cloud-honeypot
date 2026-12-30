# Configuration

`deploy.py` flags map to CloudFormation template parameters. Omitted flags keep
the stack's current value, or the default on the first run.

## Flags

| Flag | Parameter | Default | Meaning |
| --- | --- | --- | --- |
| `--stack` | (stack name) | required | CloudFormation stack name. |
| `--region` | (stack region) | required | Where to run. Pick a region nothing else of yours uses. |
| `--profile` | (AWS CLI) | `AWS_PROFILE`, then default | AWS CLI profile to deploy with. |
| `--log-destination` | `LogDestination` | `regional` | `regional`, `central` or `both`. |
| `--central-bucket` | `CentralBucketName` | | Central CloudTrail bucket in another account. |
| `--central-region` | `CentralBucketRegion` | | Region of that bucket and its trail. |
| `--central-account` | `CentralAccountId` | | 12-digit account of that trail. |
| `--central-kms-key` | `CentralKmsKeyArn` | | The bucket's default KMS key, if it uses SSE-KMS. |
| `--instance-type` | `InstanceType` | `t4g.micro` | `t2.micro`, `t3.micro`, `t3.small`, `t4g.micro`, `t4g.small` (t4g uses the arm64 AMI). |
| `--site-name` | `SiteName` | made up | Fictional product name on the public site. |
| `--target` | `AppTarget` | `honeypot` | `target` of every access log record. |
| `--env` | `AppEnv` | `prod` | `env` of every access log record. |
| `--bucket-prefix` | `BucketNamePrefix` | `honeypot-logs` | Bucket name is `<prefix>-<account>-<region>`. |
| `--retention-days` | `LogRetentionDays` | `90` | Expiry for flow logs, access logs and captures. |
| `--log-readers` | `LogReaderPrincipalArns` | | Principals allowed to read the regional logs. |
| `--abuseipdb-daily-budget N` | `AbuseIpdbDailyBudget` | `900` | Most AbuseIPDB checks per UTC day (1 to 1000). |
| `--no-geo` | | off | Skip the DB-IP download; the console runs without locations. |
| `--no-abuseipdb` | | off | Do not deploy the AbuseIPDB lookup function. |
| `--reporting` | `Reporting` | `off` | `off` or `dry-run`. `on` is not available yet. See [Checks and reporting](reporting.md). |
| `--no-selftest` | `SelfTestCodeKey` | self-test on | Do not create the hourly self-test function. |
| `--old-captures` | | `mask` | Capture files from before credentials were masked: `mask` rewrites them, `delete` removes them. |
| `--rotate-password` | | off | Make a new operator credential. |
| `--password-file PATH` | | | Write the credential to a 0600 file instead of printing it. |
| `--replace` | | off | Replace the instance with nothing else changed. |
| `--no-instance` | | off | Create only the network and bucket, no instance. |
| `--wheels-dir DIR` | | | Use pre-downloaded instance wheels. |

## Parameters without a flag

| Parameter | Default | Meaning |
| --- | --- | --- |
| `S3PrefixListId` | looked up | The region's S3 managed prefix list, used for the egress rule. |
| `VpcCidr`, `SubnetCidr`, `AzIndex` | random `10.x.y.0/24`, `0` | Network layout, chosen on the first run. |
| `SensorId` | set by the script | Random ID that stands in for this sensor in reports. |
| `ReportCodeKey` | set by the script | S3 key of the reporting function code. Empty unless `--reporting dry-run`. |
| `GeoCityDbKey`, `GeoAsnDbKey` | set by the script | S3 keys of the DB-IP databases. |
| `IntelCodeKey` | set by the script | S3 key of the AbuseIPDB lookup function code. The function exists only when this is set. |

## Retention

`--retention-days` sets the S3 lifecycle expiry for flow logs, access logs and
captures. The instance also prunes its own SQLite to the same window.
