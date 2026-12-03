# Isolated lab guide

The lab is a deterministic simulator, not a shell or webshell. It does not execute commands or mount the vulnerable PHP fixture.

1. Use a disposable host or VM and keep Docker patched.
2. From the project root, start it with `cargo run -- lab up`.
3. Confirm the published port is loopback-only with `docker compose -f lab/docker-compose.yml ps`; the compose file binds `127.0.0.1:8088`.
4. Check health: `curl http://127.0.0.1:8088/index.php?mode=health`.
5. Try a fixed simulation: `curl 'http://127.0.0.1:8088/index.php?mode=simulate&operation=hostname'`.
6. Try an unknown operation: `curl -i 'http://127.0.0.1:8088/index.php?mode=simulate&operation=unknown'`. It should return HTTP 400.
7. Stop the lab with `cargo run -- lab down`.

The Docker network is internal, the container runs unprivileged with dropped capabilities, and its root filesystem is read-only. Do not add shell execution, mount host directories or secrets, or attach the lab to a non-isolated network.
