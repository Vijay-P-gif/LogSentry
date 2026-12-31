# LogSentry – Sample Security Incident Report

## 1. Incident Overview

LogSentry analysed the sample authentication log and identified suspicious login activity.

- Total login attempts: 60
- Failed login attempts: 40
- Successful login attempts: 20
- Security alerts generated: 12
- Malformed or unsupported lines: 3

## 2. What Happened?

The sample log contains repeated failed login attempts from suspicious IP addresses. LogSentry detected patterns that matched its brute-force and possible password-spray detection rules.

These alerts indicate suspicious activity but do not independently prove that an account was compromised.

## 3. Timeline

The dashboard visualises failed login activity over time. Repeated failures within the configured 120-second detection window can trigger an alert.

The exact timestamps and source IP addresses should be verified against the uploaded log and dashboard before investigating further.

## 4. Recommended Defences

1. **Account Lockout:** Temporarily lock accounts after repeated failed login attempts, with safeguards against denial-of-service abuse.
2. **Rate Limiting:** Restrict repeated authentication attempts from the same source.
3. **Multi-Factor Authentication (MFA):** Require an additional verification step for user accounts.
4. **Monitoring:** Review suspicious IP addresses and investigate unusual login patterns.
5. **Alerting:** Notify administrators when brute-force or password-spray patterns are detected.

## 5. Conclusion

LogSentry demonstrates how authentication logs can be analysed to identify suspicious login behaviour. Its dashboard provides summary statistics, a failed-login chart, flagged IP addresses and security alerts.

This report uses fictional sample data for educational purposes. It does not represent a confirmed real-world security incident.
