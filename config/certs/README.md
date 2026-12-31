# Custom / Corporate CA Certificates (`config/certs/`)

Place any PEM-encoded corporate or firewall Root CA certificates (for example, a FortiGate Deep SSL Inspection CA certificate such as `Fortinet_CA_SSL.cer` or `fortigate-ca.crt`) in this directory before running `docker compose build`.

Supported file extensions:
- `*.crt`
- `*.cer`
- `*.pem`

During `docker compose build syslog-app`, the `Dockerfile` automatically:
1. Imports every `.crt` / `.cer` / `.pem` certificate in `config/certs/` into `/usr/local/share/ca-certificates/` and `/etc/ssl/certs/ca-certificates.crt` **before** running `apk add`, so Alpine package downloads verify cleanly over HTTPS behind SSL-inspecting firewalls.
2. Runs `update-ca-certificates` so `curl`, `git`, and the Go runtime inside the running `syslog-app` container permanently trust the corporate CA.

> **Security Note:** Certificate files (`*.crt`, `*.cer`, `*.pem`) in this directory are ignored by `.gitignore` and will not be committed to git.
