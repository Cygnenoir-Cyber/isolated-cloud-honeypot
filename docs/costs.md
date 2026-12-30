# Costs

One sensor costs about **USD 8.50 a month**. These are AWS list prices for
Mumbai (`ap-south-1`), 730 hours a month, checked on 23 December 2026. Other
regions differ a little, so check the current price for yours.

| Item | USD a month |
| --- | --- |
| EC2 `t4g.micro` (the default) | 4.09 |
| Public IPv4 address | 3.65 |
| 8 GB gp3 volume | 0.73 |
| **Total** | **8.47** |

`t3.micro` works too, but its compute costs about twice as much. Stacks made
before `t4g.micro` became the default keep their type on update; add
`--instance-type t4g.micro` to move.

**There is no free year any more.** AWS replaced the 12-month free tier with
credits for new accounts. A new account can pay for a sensor with its credits
until they run out; after that the table above applies. Set an AWS Budgets
alert when you start.

These add cents or nothing:

| Item | Cost |
| --- | --- |
| CPU credits | Set to `standard`: a busy instance slows down instead of billing extra. |
| S3 gateway endpoint | Free. |
| S3 storage and requests | Cents. Storage is bounded by the retention window. |
| VPC flow logs to S3 | Log delivery is charged by volume; small for one instance. |
| Lambda (lookups, self-test, central forwarder, report previews) | Within the always-free allowance of 1 million requests and 400,000 GB-seconds a month, which all functions in the account share. The lookup and preview functions run about 8,700 times a month each, the self-test 730 times, for a few seconds. |
| EventBridge scheduled rules | Free. |
| AbuseIPDB | Free plan, 1,000 checks a day; the project stops at 900 by default. |
| DB-IP Lite databases | Free (CC BY 4.0). |

Attack volume does not raise the bill beyond pennies: the instance does not
scale, and lookups are capped by the daily budget.
