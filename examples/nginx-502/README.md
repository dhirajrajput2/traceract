# nginx 502 example

Minimal nginx proxy with a small Python app for trying traceract against a 502.

## Start

```sh
docker compose up -d
curl http://127.0.0.1:8080/        # 200 from the app
trace http://localhost:8080/       # ALL GOOD
```

## Break it

Stop the app container:

```sh
docker compose stop app
curl http://127.0.0.1:8080/        # 502 Bad Gateway
trace http://localhost:8080/       # 502 verdict
```

## Fix it

Start the app container again:

```sh
docker compose start app
curl http://127.0.0.1:8080/        # 200 again
```

Clean up with `docker compose down`.
