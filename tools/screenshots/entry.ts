// Page entry served in place of the app's own screenshot entry (see connect.mjs): the app with its
// mocked backend, signed out and connected to a self-hosted server. `@hangar` is the app checkout.
import "@hangar/tools/readme-shots/mock";

declare const __SERVER_VERSION__: string;
declare const __SERVER_HOST__: string;

const baseUrl = `https://${__SERVER_HOST__}/api/v1`;
const answers: Record<string, unknown> = {
  account_status: {
    baseUrl,
    official: false,
    devicesUrl: `https://${__SERVER_HOST__}/account/devices`,
    state: { kind: "idle", notice: null },
    otherSignIns: [],
  },
  account_projects: [],
  // What the app's connection test reports for a server that runs as it should.
  account_check_server: {
    baseUrl,
    api: { kind: "ok" },
    relay: { kind: "ok", version: __SERVER_VERSION__ },
    live: { kind: "ok" },
    relayHost: __SERVER_HOST__,
    relaySource: "derived",
  },
};

const internals = (window as unknown as {
  __TAURI_INTERNALS__: { invoke: (cmd: string, args: unknown) => Promise<unknown> };
}).__TAURI_INTERNALS__;
const mocked = internals.invoke.bind(internals);
internals.invoke = (cmd, args) =>
  cmd in answers ? Promise.resolve(answers[cmd]) : mocked(cmd, args);

void import("@hangar/src/main");
