import { defineRailway, project, service, volume } from "railway/iac";

// Layout only. Do not apply this file, and do not deploy, until that is asked for.
// `railway config apply` is the command that would create these services.
//
// Two services from this repo:
//   canary-site  — apps/site/Dockerfile, public HTTP
//   canary-seed  — the root Dockerfile, mainnet libp2p on internal port 18620
//
// The seed image entrypoint is `canary node --network mainnet --listen-public`.
// RPC stays on 127.0.0.1:18621 and is not published. The seed also listens
// on 18622 for a read-only explorer. The site shows it only when
// EXPLORER_UPSTREAM points at that port. EXPLORER_UPSTREAM_BACKUP, when
// set, is tried if the primary explorer refuses the connection or returns
// 502/503/504. The headline and honeypot
// public keys are pinned in the source this image would copy. This file has
// not been applied, and the seed has not been deployed.
//
// Railway's public HTTP domain does not carry this node's TCP. libp2p here is
// TCP + Noise + Yamux only; there is no websocket transport. After a later
// deploy, expose the seed with one TCP proxy on application port 18620:
//   railway tcp-proxy create --port 18620
// Railway assigns the public host and port (they are not 18620). The process
// advertises /ip4/0.0.0.0/tcp/18620. The peer id is the key in /data/p2p.key,
// which stays across restarts. After the proxy exists, put host:port in the
// desktop app's seeds.txt, or add it on the Network screen. The installer
// does not contain that address. A peer id on the multiaddr is optional.
// One replica: a TCP proxy balances across replicas at random.

export default defineRailway(() => {
  const chain = volume("canary-mainnet", {
    sizeMB: 1024,
  });

  const site = service("canary-site", {
    build: {
      builder: "DOCKERFILE",
      dockerfilePath: "apps/site/Dockerfile",
      watchPatterns: ["apps/site/**"],
    },
    healthcheck: "/",
    replicas: 1,
  });

  const seed = service("canary-seed", {
    build: {
      builder: "DOCKERFILE",
      dockerfilePath: "Dockerfile",
      watchPatterns: [
        "Dockerfile",
        "deploy/**",
        "Cargo.toml",
        "Cargo.lock",
        "crates/**",
        "rust-toolchain.toml",
      ],
    },
    replicas: 1,
    volumeMounts: {
      "/data": chain,
    },
  });

  return project("canary", {
    resources: [site, seed, chain],
  });
});
