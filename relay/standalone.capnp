using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  # Only a trusted local TLS proxy may supply the original protocol.
  sockets = [(name = "http", address = "127.0.0.1:8787",
    http = (forwardedProtoHeader = "X-Forwarded-Proto"), service = "relay")],
  services = [
    (name = "internet", network = (allow = [])),
    (name = "state", disk = (writable = true)),
    (name = "relay", worker = (
      modules = [(name = "worker.mjs", esModule = embed "worker.mjs")],
      compatibilityDate = "2026-12-10",
      bindings = [
        (name = "ROOMS", durableObjectNamespace = "Room"),
        (name = "DARKBAND_RELAY_ORIGIN", fromEnvironment = "DARKBAND_RELAY_ORIGIN"),
        (name = "DARKBAND_MASTER_SHA256", fromEnvironment = "DARKBAND_MASTER_SHA256"),
        (name = "DARKBAND_ATTACHMENT_BYTES", fromEnvironment = "DARKBAND_ATTACHMENT_BYTES"),
        (name = "DARKBAND_MONITOR_TOKEN", fromEnvironment = "DARKBAND_MONITOR_TOKEN"),
      ],
      durableObjectNamespaces = [(className = "Room", uniqueKey = "darkband-room-v1", enableSql = true)],
      durableObjectStorage = (localDisk = "state"),
    )),
  ],
);
