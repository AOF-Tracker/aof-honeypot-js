# Security

Use [private vulnerability reporting](https://github.com/AOF-Tracker/aof-honeypot-js/security/advisories/new) for security issues. Include the affected commit, expected behavior and a minimal reproduction with synthetic data. Keep credentials, visitor information and real event logs out of GitHub issues.

Use this sensor only on infrastructure you operate or have permission to monitor. Limit request volume and resource use at ingress. Review your disclosure and retention practices before enabling reports. Treat detection as a lead for investigation. Automated link previews and legitimate crawlers can trigger alerts.

Keep `AOF_API_KEY`, `AOF_SENSOR_SECRET` and any generated `sensor.key` server-side. For a shared collector, restrict ingress to the trusted proxy, preserve the requested Host and limit traffic separately on each site. All configured sites share the upload queue and reporting account. If a key leaks, revoke it in [API Keys](https://aoftracker.org/#keys), generate a replacement and update every affected deployment. Review recent submissions. Submit only shareable indicators through the [reporting API](https://aoftracker.org/docs#reports). Reports publish automatically. Keep credentials, identifying details and controlled tests private.

Use `AOF_MODE=shadow` for testing. Keep raw headers, synthetic tokens, request bodies, cookies and session references out of proxy logs. The detector compares only synthetic values in its own routes. Never configure a real application to accept them. Fingerprint matches and product claims stay local and are not proof of framework identity.
