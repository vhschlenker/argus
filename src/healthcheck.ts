/**
 * Docker HEALTHCHECK for both containers of the image. Each container runs
 * exactly one server: pangolin-audit on PORT (default 8001) or the TrueNAS
 * gateway on 8000. Probe PORT if set, otherwise both; healthy if any answers.
 */
const ports = process.env.PORT ? [process.env.PORT] : ["8001", "8000"];

const results = await Promise.all(
  ports.map((port) =>
    fetch(`http://127.0.0.1:${port}/healthz`, { signal: AbortSignal.timeout(4000) }).then(
      (res) => res.ok,
      () => false,
    ),
  ),
);
process.exit(results.some(Boolean) ? 0 : 1);
