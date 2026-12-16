import { defineRailway, project, service, volume } from "railway/iac";

// Layout only. Do not apply this file, and do not deploy, until that is asked for.
// `railway config apply` is the command that would create these services.
//
// Two services from this repo:
//   canary-site  — apps/site/Dockerfile, public HTTP
//   canary-seed  — the root Dockerfile, testnet libp2p on internal port 18520
//
// The seed image entrypoint is `canary node --network testnet --listen-public`.
// It does not start mainnet. Mainnet still refuses to launch while the headline
// contains PLACEHOLDER and the honeypot public keys are empty.
//
// Railway's public HTTP domain does not carry this node's TCP. libp2p here is
// TCP + Noise + Yamux only; there is no websocket transport. After a later
// deploy, expose the seed with one TCP proxy on application port 18520:
//   railway tcp-proxy create --port 18520
// Railway assigns the public host and port (they are not 18520). The process
// advertises /ip4/0.0.0.0/tcp/18520, and its peer id is a new identity on every
// start, so the dial address has to be written down from the proxy after boot.
// One replica: a TCP proxy balances across replicas at random.

export default defineRailway(() => {
  const chain = volume("canary-testnet", {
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
