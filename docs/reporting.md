# Checks and reporting

## Reporting is off

**This honeypot shares nothing today.** Reporting is off by default, and off
means that nothing for it exists in your account: no function, no role, no
schedule.

Later versions will **require** reporting: a sensor will send what it saw to a
shared intelligence platform. That platform does not accept reports yet, and
`--reporting on` is refused until it does. You will be told in the changelog
before it becomes required.

| `--reporting` | What happens |
| --- | --- |
| `off` (default) | Nothing is created and nothing is shared. |
| `dry-run` | A function in your account writes what a report would contain to `reports/preview/` in your own bucket, every 5 minutes. It has no platform address and no key, and sends nothing. |
| `on` | Not available yet. |

## What a report holds

The format is `cygne.report/1` (`schemas/cygne-report-1.json`).

* Logins and exploit attempts, one by one: time, source address and port,
  masked request, the matching rules with their CVE, CWE and ATT&CK numbers.
* Everything else as a count per source address and port for each hour.
* At most 200 logins and exploits a day are listed one by one, and at most 50
  from one address. The rest is added to the hourly counts.
* Nothing from an address the operator has signed in from. Attempts
  with the operator's username are held from any address.
* Nothing until a self-test has passed. A stack with `--no-selftest` therefore
  has empty previews.
* A sequence number and the SHA-256 of the previous report, so a missing or
  changed report shows. The signature stays empty in dry-run.

Your sensor appears only as a random ID such as `cn-7f3k9q2m-s01` and a
country. Its addresses, host name, site name, account ID,
instance ID, bucket, network IDs and ARNs are replaced with that ID, also when
they are written in URL, base64, hex or decimal form. A record that still
holds one of them after that is held back. Names that thousands of machines
share, such as `localhost` or `server`, are left as they are: they identify
nobody, and replacing them would change what the attacker sent.

Reporting starts from the moment you switch it on. Older captures are not
reported. AbuseIPDB results are never part of a report.

## Checks on every record

The sensor checks each request before it counts as data: complete fields, a
public source address, a completed connection, a sensible time, no duplicate,
the same result when the rules run again, no email address as a username, not
the operator's own username, and no test password. A record that fails is kept in your bucket with the reason
in `held`, is listed on the console's Settings page and is never reported.

## Self-test

Once an hour a small Lambda function outside the honeypot's network sends it
four harmless test attacks, including two logins with a made-up password, and
checks what became of the last ones:

* each was recorded and matched its rule;
* the made-up password is in no capture file, database row or access log in
  the regional bucket (copies sent to a central bucket are not read);
* the sensor's clock agrees with S3 to within 5 minutes;
* only ports 80 and 443 are open;
* the sensor's own daily attempt to reach the internet failed, and the VPC flow
  logs show it as rejected (destination 1.1.1.1, port 443).

The test requests carry one-time markers, so they are not counted as attacks.
After two failures in a row, new records are marked unverified until a test
passes. The same happens when no result arrives for three hours. The result is on the console's Settings page and in
`selftest/control.json`. `--no-selftest` leaves the function out.

## Rules

`honeypot/rules/rules.json` holds the detection rules. Each has an ID, a
version, patterns, and its ATT&CK, CWE and CVE numbers. The format is
`schemas/cygne-rules-1.json`. A rule that changes gets a higher version, and
so does the rule set.
