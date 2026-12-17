// First-party WebAuthn encoding and request helpers. No third-party imports.
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const CSRF = /^[A-Za-z0-9]{64}$/;
const INVITE = /^[A-Za-z0-9_-]{43}$/;

function fail() {
  throw new TypeError("Owner sign-in could not continue");
}

function object(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) fail();
  return value;
}

function view(value) {
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  fail();
}

export function encodeBase64url(value, maxBytes = 65536) {
  const bytes = view(value);
  if (bytes.length === 0 || bytes.length > maxBytes) fail();
  const parts = [];
  for (let offset = 0; offset < bytes.length; offset += 2048) {
    parts.push(String.fromCharCode(...bytes.subarray(offset, offset + 2048)));
  }
  return btoa(parts.join("")).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function decodeBase64url(value, maxBytes = 65536) {
  if (typeof value !== "string" || value.length > Math.ceil(maxBytes * 4 / 3)
      || !BASE64URL.test(value) || value.length % 4 === 1) fail();
  let binary;
  try {
    binary = atob(value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "="));
  } catch {
    fail();
  }
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  if (encodeBase64url(bytes, maxBytes) !== value) fail();
  return bytes;
}

function fixedDecode(value, length) {
  const bytes = decodeBase64url(value, length);
  if (bytes.length !== length) fail();
  return bytes;
}

function descriptors(values) {
  if (values === undefined) return undefined;
  if (!Array.isArray(values) || values.length > 96) fail();
  return values.map((item) => {
    const descriptor = object(item);
    if (descriptor.type !== "public-key") fail();
    return {...descriptor, id: decodeBase64url(descriptor.id, 1023)};
  });
}

export function registrationOptions(serverOptions, hostname) {
  const options = object(serverOptions);
  const user = object(options.user);
  if (typeof hostname !== "string" || !hostname || object(options.rp).id !== hostname
      || options.attestation !== "none"
      || object(options.authenticatorSelection).residentKey !== "required"
      || options.authenticatorSelection.userVerification !== "required") fail();
  const exclude = descriptors(options.excludeCredentials);
  return {
    ...options,
    challenge: fixedDecode(options.challenge, 32),
    user: {...user, id: fixedDecode(user.id, 32)},
    ...(exclude === undefined ? {} : {excludeCredentials: exclude}),
  };
}

export function assertionOptions(serverOptions, hostname) {
  const options = object(serverOptions);
  if (typeof hostname !== "string" || !hostname || options.rpId !== hostname
      || options.userVerification !== "required") fail();
  // Discoverable credentials are required; don't silently add an allow-list
  // or identifier fallback that would change the authentication flow.
  if (options.allowCredentials !== undefined
      && (!Array.isArray(options.allowCredentials) || options.allowCredentials.length !== 0)) fail();
  return {...options, challenge: fixedDecode(options.challenge, 32)};
}

function credentialBase(credential) {
  const provided = object(credential);
  if (provided.type !== "public-key") fail();
  const rawId = encodeBase64url(provided.rawId, 1023);
  if (provided.id !== rawId) fail();
  const response = object(provided.response);
  return {
    id: rawId,
    rawId,
    type: "public-key",
    response: {clientDataJSON: encodeBase64url(response.clientDataJSON, 4096)},
  };
}

export function serializeRegistration(credential) {
  const output = credentialBase(credential);
  output.response.attestationObject = encodeBase64url(credential.response.attestationObject, 32768);
  return output;
}

export function serializeAssertion(credential) {
  const output = credentialBase(credential);
  const response = credential.response;
  const userHandle = view(response.userHandle);
  if (userHandle.length !== 32) fail();
  Object.assign(output.response, {
    authenticatorData: encodeBase64url(response.authenticatorData, 16384),
    signature: encodeBase64url(response.signature, 2048),
    userHandle: encodeBase64url(userHandle, 32),
  });
  return output;
}

async function localJson(fetcher, path, body, token) {
  const headers = {"Accept": "application/json"};
  let method = "GET";
  if (body !== undefined) {
    if (!CSRF.test(token)) fail();
    method = "POST";
    headers["Content-Type"] = "application/json";
    headers["X-CSRFToken"] = token;
  }
  const response = await fetcher(path, {
    method,
    headers,
    credentials: "same-origin",
    mode: "same-origin",
    redirect: "error",
    cache: "no-store",
    referrerPolicy: "no-referrer",
    ...(body === undefined ? {} : {body: JSON.stringify(body)}),
  });
  if (!response.ok || !(response.headers.get("Content-Type") || "").toLowerCase().startsWith("application/json")) fail();
  return object(await response.json());
}

async function browserFlow(fetcher, credentialApi, hostname, invitation) {
  const registration = invitation !== undefined;
  const base = registration ? "/owner/register/" : "/owner/login/";
  const session = await localJson(fetcher, "/owner/bootstrap/");
  if (session.authenticated !== false || typeof session.csrf_token !== "string" || !CSRF.test(session.csrf_token)) fail();
  const start = await localJson(fetcher, base + "start/", registration ? {invitation} : {}, session.csrf_token);
  const credentials = registration
    ? serializeRegistration(await credentialApi.create({publicKey: registrationOptions(start.publicKey, hostname)}))
    : serializeAssertion(await credentialApi.get({publicKey: assertionOptions(start.publicKey, hostname)}));
  const finished = await localJson(fetcher, base + "finish/", {credential: credentials}, session.csrf_token);
  if (finished[registration ? "registered" : "authenticated"] !== true) fail();
}

export async function enrollPasskey({fetcher, credentialApi, hostname, invitation}) {
  if (typeof invitation !== "string" || !INVITE.test(invitation)) fail();
  await browserFlow(fetcher, credentialApi, hostname, invitation);
}

export async function signInWithPasskey({fetcher, credentialApi, hostname}) {
  await browserFlow(fetcher, credentialApi, hostname);
}



export async function signOutOwner({fetcher}) {
  const session = await localJson(fetcher, "/owner/bootstrap/");
  if (session.authenticated !== true || typeof session.csrf_token !== "string" || !CSRF.test(session.csrf_token)) fail();
  const result = await localJson(fetcher, "/owner/logout/", {}, session.csrf_token);
  if (result.authenticated !== false) fail();
}
