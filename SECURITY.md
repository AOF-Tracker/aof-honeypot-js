# Security

Use [private vulnerability reporting](https://github.com/AOF-Tracker/aof-honeypot-js/security/advisories/new) for security issues. Include the affected commit, expected behavior and a minimal reproduction with synthetic data. Keep credentials, visitor information and real event logs out of GitHub issues.

Use this sensor only on infrastructure you operate or have permission to monitor. Limit request volume and resource use at ingress. Review your disclosure and retention practices before enabling reports. Treat detection as a lead for investigation. Automated link previews and legitimate crawlers can trigger alerts.

Keep `AOF_API_KEY` server-side. If a key leaks, revoke it in [API Keys](https://aoftracker.org/#keys), generate a replacement and update every affected deployment. Review recent submissions. Submit only shareable indicators through the [reporting API](https://aoftracker.org/docs#reports). Reports publish automatically. Keep credentials, identifying details and controlled tests private.
