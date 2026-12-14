# Answer review

Attempt the labs before using this page. These are disclosed training answers, not a credential or exam.

| Answer field | Expected value | Evidence |
|---|---|---|
| `dns_name` | `lab.example.test` | DNS query in synthetic PCAP |
| `dns_answer` | `192.0.2.50` | DNS answer in synthetic PCAP |
| `http_path` | `/docs` | HTTP request URI in synthetic PCAP |
| `failed_logins` | `3` (JSON number) | Three event objects with `login_failed` |
| `marker_rule` | `TrainingMarker` | Bundled YARA rule and its match |
| `vulnerable_endpoint` | `/items` | Concatenated toy SQL query |
| `fixed_endpoint` | `/items-safe` | Parameterized query |

A complete answer file:

```json
{
  "dns_name": "lab.example.test",
  "dns_answer": "192.0.2.50",
  "http_path": "/docs",
  "failed_logins": 3,
  "marker_rule": "TrainingMarker",
  "vulnerable_endpoint": "/items",
  "fixed_endpoint": "/items-safe"
}
```

Lab 1: a 200 response confirms a response, not application completeness. Lab 2: open TCP means an accepting service, not a confirmed exploit. Lab 3: a template marker validates a match workflow. Lab 4: generated packet bytes are not an observed real-world session. Lab 5: query parameters keep supplied values separate from SQL syntax. Lab 6: a tiny known wordlist is not a password-strength benchmark. Lab 7: match, metadata and digest observations need context. Lab 8: a useful report states evidence, remediation, retest and uncertainty separately.
