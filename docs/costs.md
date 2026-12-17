# Costs

The design stays inside the AWS free tier for a new account and adds no paid
service. Check current pricing for your region.

| Item | Cost |
|---|---|
| EC2 `t3.micro` or `t2.micro` | 750 hours a month in the 12-month free tier. CPU credits are `standard`, so a busy instance slows down instead of billing extra. |
| 8 GB gp3 volume | Within the free tier's EBS allowance. |
| Public IPv4 address | 750 hours a month free for the first 12 months, then about USD 3.60 a month. This is the one steady cost after the free year. |
| S3 gateway endpoint | Free. |
| S3 storage and requests | Small. Storage is bounded by the retention window; requests (capture export, lookups, sync) cost cents a month. |
| VPC flow logs to S3 | Log delivery charges apply beyond the free tier; small for one instance. |
| Lambda (central forwarder, AbuseIPDB lookups) | Within the always-free allowance of 1 million requests and 400,000 GB-seconds a month. The lookup function runs about 8,700 times a month at 128 MB for a few seconds. |
| EventBridge scheduled rule | Free. |
| AbuseIPDB | Free plan, 1,000 checks a day; the project stops at 900 by default. |
| DB-IP Lite databases | Free (CC BY 4.0). |

Attack volume does not raise the bill beyond pennies: the instance does not
scale, and lookups are capped by the daily budget.
