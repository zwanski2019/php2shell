# Architecture

`php2shell scan` walks a source tree without following symbolic links, reads PHP files as UTF-8, applies line-oriented regular-expression rules, and adds a conservative same-file input/process-sink correlation finding. Each result includes a file, line, rule ID, evidence excerpt, severity, and remediation.

The scanner reports review leads rather than claiming exploitability. It is not an AST-based or interprocedural taint engine and does not resolve aliases, dynamic dispatch, or control flow.

`php2shell lab` invokes Docker Compose with a fixed set of lifecycle arguments. The PHP lab itself never starts a process. It returns deterministic mock results for three fixed operations. The container binds only to host loopback, uses an internal Docker network, drops capabilities, has a read-only root filesystem, and runs as an unprivileged user.
