import type { ServerProviderUsageWindow } from "@t3tools/contracts";
import * as HostProcess from "@t3tools/shared/HostProcess";
import type { ManagedServerProvider } from "@t3tools/provider-core/server/snapshot";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as HttpClientResponse from "effect/http/HttpClientResponse";

const OAUTH_TOKEN_URL = "https://auth.kimi.com/api/oauth/token";
const USAGES_URL = "https://api.kimi.com/coding/v1/usages";
const CLIENT_ID = "17e5f671-d194-4dfb-9706-5516cb48c098";
const KIMI_CODE_HOME_ENV = "KIMI_CODE_HOME";
const FIVE_HOUR_MINUTES = 5 * 60;
const WEEK_MINUTES = 7 * 24 * 60;
const MONTH_MINUTES = 30 * 24 * 60;
const TOKEN_REFRESH_SKEW_MS = 60_000;

const CredentialsSchema = Schema.Struct({
  access_token: Schema.String,
  refresh_token: Schema.String,
  expires_at: Schema.Number,
  token_type: Schema.optional(Schema.String),
  scope: Schema.optional(Schema.String),
});
type Credentials = typeof CredentialsSchema.Type;

const OAuthRefreshResponseSchema = Schema.Struct({
  access_token: Schema.String,
  refresh_token: Schema.String,
  token_type: Schema.optional(Schema.String),
  expires_in: Schema.Number,
  scope: Schema.optional(Schema.String),
});

const RatioWindowSchema = Schema.Struct({
  used_ratio: Schema.Number,
  reset_time: Schema.optional(Schema.String),
});

const KimiUsagesResponseSchema = Schema.Struct({
  usage: Schema.optional(
    Schema.Struct({
      limit: Schema.String,
      used: Schema.String,
      remaining: Schema.String,
      resetTime: Schema.optional(Schema.String),
    }),
  ),
  limits: Schema.optional(
    Schema.Array(
      Schema.Struct({
        window: Schema.Struct({ duration: Schema.Number, timeUnit: Schema.String }),
        detail: Schema.Struct({
          limit: Schema.String,
          used: Schema.String,
          remaining: Schema.String,
          resetTime: Schema.optional(Schema.String),
        }),
      }),
    ),
  ),
  usages: Schema.optional(
    Schema.Struct({
      limit_5h: Schema.optional(RatioWindowSchema),
      limit_7d: Schema.optional(RatioWindowSchema),
      limit_month_total: Schema.optional(RatioWindowSchema),
      limit_month_code: Schema.optional(RatioWindowSchema),
    }),
  ),
});

class KimiUsageError extends Schema.TaggedError<KimiUsageError>()("KimiUsageError", {
  message: Schema.String,
  cause: Schema.optional(Schema.Unknown),
}) {}

const decodeCredentialsJson = Schema.decodeUnknownEffect(Schema.fromJsonString(CredentialsSchema));
const decodeRefreshResponseJson = Schema.decodeUnknownEffect(OAuthRefreshResponseSchema);
const decodeUsagesResponseJson = Schema.decodeUnknownEffect(KimiUsagesResponseSchema);
const encodeCredentialsJson = Schema.encodeEffect(Schema.fromJsonString(CredentialsSchema));

function percentFromRatio(ratio: number): number {
  return Math.max(0, Math.min(100, ratio * 100));
}

function percentFromAmounts(used: string, limit: string): number | undefined {
  const u = Number(used);
  const l = Number(limit);
  if (!Number.isFinite(u) || !Number.isFinite(l) || l <= 0) return undefined;
  return Math.max(0, Math.min(100, (u / l) * 100));
}

function ratioWindowToUsageWindow(
  id: string,
  kind: ServerProviderUsageWindow["kind"],
  label: string,
  windowDurationMins: number,
  window: { readonly used_ratio: number; readonly reset_time?: string | undefined } | undefined,
): ServerProviderUsageWindow | undefined {
  if (!window) return undefined;
  return {
    id,
    kind,
    label,
    windowDurationMins,
    usedPercent: percentFromRatio(window.used_ratio),
    ...(window.reset_time ? { resetsAt: window.reset_time } : {}),
  };
}

function responseToWindows(
  response: typeof KimiUsagesResponseSchema.Type,
): ServerProviderUsageWindow[] {
  const windows: ServerProviderUsageWindow[] = [];
  const ratio = response.usages;
  if (ratio) {
    const session = ratioWindowToUsageWindow(
      "session",
      "session",
      "Session (5h)",
      FIVE_HOUR_MINUTES,
      ratio.limit_5h,
    );
    const weekly = ratioWindowToUsageWindow(
      "weekly",
      "weekly",
      "Weekly",
      WEEK_MINUTES,
      ratio.limit_7d,
    );
    const monthly = ratioWindowToUsageWindow(
      "monthly",
      "monthly",
      "Monthly",
      MONTH_MINUTES,
      ratio.limit_month_total,
    );
    if (session) windows.push(session);
    if (weekly) windows.push(weekly);
    if (monthly) windows.push(monthly);
  }

  if (windows.length === 0) {
    const weekly = response.usage;
    if (weekly) {
      const usedPercent = percentFromAmounts(weekly.used, weekly.limit);
      if (usedPercent !== undefined) {
        windows.push({
          id: "weekly",
          kind: "weekly",
          label: "Weekly",
          windowDurationMins: WEEK_MINUTES,
          usedPercent,
          ...(weekly.resetTime ? { resetsAt: weekly.resetTime } : {}),
        });
      }
    }
    const firstLimit = response.limits?.[0];
    if (firstLimit && firstLimit.window.timeUnit === "TIME_UNIT_MINUTE") {
      const usedPercent = percentFromAmounts(firstLimit.detail.used, firstLimit.detail.limit);
      if (usedPercent !== undefined) {
        windows.push({
          id: "session",
          kind: "session",
          label: `${firstLimit.window.duration}m session`,
          windowDurationMins: firstLimit.window.duration,
          usedPercent,
          ...(firstLimit.detail.resetTime ? { resetsAt: firstLimit.detail.resetTime } : {}),
        });
      }
    }
  }

  return windows;
}

const refreshToken = Effect.fn("KimiUsageLimits.refreshToken")(function* (
  credentials: Credentials,
  credentialsPath: string,
  fileSystem: FileSystem.FileSystem,
) {
  const httpClient = yield* HttpClient.HttpClient;
  const request = HttpClientRequest.post(OAUTH_TOKEN_URL).pipe(
    HttpClientRequest.bodyText(
      new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: credentials.refresh_token,
        client_id: CLIENT_ID,
      }).toString(),
      "application/x-www-form-urlencoded",
    ),
  );
  const response = yield* httpClient.execute(request).pipe(
    Effect.flatMap(HttpClientResponse.filterStatusOk),
    Effect.mapError((cause) => new KimiUsageError({ message: "Token refresh failed.", cause })),
    Effect.timeoutOption("15 seconds"),
  );
  if (Option.isNone(response)) {
    return yield* new KimiUsageError({ message: "Token refresh timed out." });
  }
  const body = yield* response.value.json.pipe(
    Effect.mapError(
      (cause) => new KimiUsageError({ message: "Token refresh body parse failed.", cause }),
    ),
  );
  const refreshed = yield* decodeRefreshResponseJson(body).pipe(
    Effect.mapError(
      (cause) => new KimiUsageError({ message: "Token refresh schema mismatch.", cause }),
    ),
  );
  const nowMs = yield* Clock.currentTimeMillis;
  const next: Credentials = {
    access_token: refreshed.access_token,
    refresh_token: refreshed.refresh_token,
    expires_at: Math.floor(nowMs / 1000) + refreshed.expires_in,
    ...(refreshed.token_type ? { token_type: refreshed.token_type } : {}),
    ...(refreshed.scope ? { scope: refreshed.scope } : {}),
  };
  const encoded = yield* encodeCredentialsJson(next).pipe(
    Effect.mapError(
      (cause) => new KimiUsageError({ message: "Credentials encode failed.", cause }),
    ),
  );
  yield* fileSystem.writeFileString(credentialsPath, encoded).pipe(Effect.ignore);
  return next.access_token;
});

const readValidAccessToken = Effect.fn("KimiUsageLimits.readValidAccessToken")(function* (
  homeDirectory: string,
  fileSystem: FileSystem.FileSystem,
  path: Path.Path,
) {
  const credentialsPath = path.join(homeDirectory, "credentials", "kimi-code.json");
  const content = yield* fileSystem.readFileString(credentialsPath).pipe(Effect.option);
  if (Option.isNone(content)) return Option.none<string>();
  const decoded = yield* decodeCredentialsJson(content.value).pipe(Effect.option);
  if (Option.isNone(decoded)) return Option.none<string>();
  const credentials = decoded.value;
  const nowMs = yield* Clock.currentTimeMillis;
  if (credentials.expires_at * 1000 > nowMs + TOKEN_REFRESH_SKEW_MS) {
    return Option.some(credentials.access_token);
  }
  return yield* refreshToken(credentials, credentialsPath, fileSystem).pipe(Effect.option);
});

const readUsages = Effect.fn("KimiUsageLimits.readUsages")(function* (accessToken: string) {
  const httpClient = yield* HttpClient.HttpClient;
  const request = HttpClientRequest.get(USAGES_URL, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  const response = yield* httpClient.execute(request).pipe(
    Effect.flatMap(HttpClientResponse.filterStatusOk),
    Effect.mapError((cause) => new KimiUsageError({ message: "Usages request failed.", cause })),
    Effect.timeoutOption("15 seconds"),
  );
  if (Option.isNone(response)) {
    return yield* new KimiUsageError({ message: "Usages request timed out." });
  }
  const body = yield* response.value.json.pipe(
    Effect.mapError((cause) => new KimiUsageError({ message: "Usages body parse failed.", cause })),
  );
  return yield* decodeUsagesResponseJson(body).pipe(
    Effect.mapError((cause) => new KimiUsageError({ message: "Usages schema mismatch.", cause })),
  );
});

export function makeKimiUsageLimitsReader(deps: {
  readonly fileSystem: FileSystem.FileSystem;
  readonly path: Path.Path;
  readonly environment: Record<string, string | undefined>;
  readonly snapshot: ManagedServerProvider;
}) {
  return Effect.fn("KimiUsageLimits.read")((_request: "view" | "refresh") =>
    Effect.gen(function* () {
      const checkedAt = DateTime.formatIso(yield* DateTime.now);
      const homeDir = yield* HostProcess.HomeDirectory;
      const configured = deps.environment[KIMI_CODE_HOME_ENV]?.trim();
      const home = configured
        ? deps.path.resolve(configured)
        : deps.path.join(homeDir, ".kimi-code");
      const tokenOption = yield* readValidAccessToken(home, deps.fileSystem, deps.path);
      const accessToken = Option.getOrUndefined(tokenOption);
      if (!accessToken) {
        yield* deps.snapshot.applyUsageLimits({
          windows: [],
          checkedAt,
          complete: false,
          needsUsageAccess: true,
        });
        return;
      }
      const result = yield* readUsages(accessToken).pipe(Effect.option);
      if (Option.isSome(result)) {
        const windows = responseToWindows(result.value);
        if (windows.length > 0) {
          yield* deps.snapshot.applyUsageLimits({
            windows,
            checkedAt,
            complete: true,
          });
        }
      }
    }).pipe(Effect.provide(FetchHttpClient.layer), Effect.ignoreCause({ log: true })),
  );
}
