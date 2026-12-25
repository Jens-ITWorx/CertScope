# CertScope

Inspect the DNS, TLS and HTTP configuration of a public hostname in one report. Each finding points to the evidence behind it and offers a practical next step.

[Try it locally](#run-locally) · [See the demo](#demo) · [Read the scoring method](docs/SCORING.md) · [Releases](https://github.com/Jens-ITWorx/CertScope/releases)

![CertScope report showing the score, evidence coverage and DNS, TLS and HTTP results for the bundled demo](docs/assets/certscope-overview.png)

## Demo

Choose **Load demo** to inspect `portfolio-demo.invalid` without making a network request. Start with **Overview** for the score and prioritized findings. Open **DNS**, **TLS** or **HTTP** for the underlying evidence. **Raw** shows the complete structured report.

![CertScope HTTP evidence tab showing response headers and their posture grades](docs/assets/certscope-http-evidence.png)

Screenshots show CertScope with the bundled example data.

## What you can inspect

| Area | Evidence |
| --- | --- |
| DNS | Address records, mail routing, SPF and DMARC, including partial answers |
| TLS | Certificate identity, hostname coverage, validity, trust and observed endpoints |
| HTTP | Redirect chain, terminal response and browser security headers |

Coverage is reported separately from the score. Errors and unavailable checks stay visible in the report, and the JSON export marks a score that rests on incomplete evidence. You can export the result as JSON or Markdown.

## Run locally

With Node.js and npm:

```sh
npm ci
npm run dev
```

Open [localhost:3000](http://localhost:3000) and choose **Load demo**, or enter a public hostname to start an inspection.

With Docker Compose:

```sh
docker compose -f docker-compose.standalone.yml up -d --build
```

Open [localhost:1251](http://localhost:1251). For a public installation, review the [security policy](SECURITY.md) and [threat model](docs/THREAT_MODEL.md).

## Project documentation

- [Scoring and evidence coverage](docs/SCORING.md)
- [App structure and collectors](docs/ARCHITECTURE.md)
- [Security policy](SECURITY.md)

## License

CertScope is released under the [MIT License](LICENSE).
