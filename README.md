# Traceract

Browser se response tak ka rasta, layer by layer: DNS -> TCP -> TLS -> HTTP.

## Run (Windows PowerShell)
    python -m venv .venv
    .venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    python -m traceract example.com
    python -m traceract https://www.github.com --report out.json
    python -m unittest -v

## Status
- [x] Stage 0  URL parsing (traceract/target.py)
- [x] Stage 1  DNS layer (traceract/layers/dns_layer.py)
- [ ] Stage 2  TCP
- [ ] Stage 3  TLS
- [ ] Stage 4  HTTP
- [ ] Stage 5+ detection, verdict, output polish
