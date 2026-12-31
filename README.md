# vuln-web-labs

Two intentionally vulnerable web labs for practicing web/API security testing.

- `medium/`: 20 challenges with medium-level, realistic defenses.
- `hard/`: the same 20 challenge areas with layered defenses; most flags need chained bugs.

Each lab also has tool-check endpoints (IDOR, public data, soft 403, email change, reflected CORS, HS256 JWT).

## Run

    docker build -t lab ./medium
    docker run --rm -p 127.0.0.1:8097:8097 lab

Flags are random per start and stored in `/app/flags.txt` inside the container.
`SOLUTIONS.md` in each folder contains spoilers.

**Warning:** these apps contain real command-injection and deserialization bugs.
Run them only in an isolated container, bound to 127.0.0.1. Never expose them to a network you do not control.
