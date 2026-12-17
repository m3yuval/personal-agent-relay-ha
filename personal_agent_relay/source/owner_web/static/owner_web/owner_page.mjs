import {enrollPasskey, signInWithPasskey, signOutOwner} from "./passkey_helpers.mjs";

const actions = document.getElementById("owner-actions");
if (actions) {
  const status = document.getElementById("owner-status");
  const login = document.getElementById("owner-sign-in");
  const enroll = document.getElementById("owner-enroll");
  const invite = document.getElementById("owner-invitation");
  const loginButton = document.getElementById("sign-in-button");
  const enrollButton = document.getElementById("enroll-button");
  const supported = window.location.protocol === "https:" && window.isSecureContext && window.top === window
    && typeof window.PublicKeyCredential === "function" && typeof navigator.credentials?.create === "function"
    && typeof navigator.credentials?.get === "function";
  let busy = false;
  let signedIn = false;

  const report = (message) => { status.textContent = message; };
  const update = () => {
    loginButton.disabled = enrollButton.disabled = !supported || busy || signedIn;
    actions.setAttribute("aria-busy", String(busy));
  };

  async function work(register) {
    if (!supported || busy || signedIn) return;
    busy = true;
    update();
    const options = {
      fetcher: window.fetch.bind(window), credentialApi: navigator.credentials, hostname: window.location.hostname,
    };
    let enrolled = false;
    try {
      if (register) {
        const invitation = invite.value.trim();
        invite.value = "";
        report("Follow your browser’s prompt to create your passkey.");
        await enrollPasskey({...options, invitation});
        enrolled = true;
        report("Passkey created. Sign in with it to open your website session.");
      } else {
        report("Follow your browser’s prompt to sign in.");
        await signInWithPasskey(options);
        signedIn = true;
        report("You are signed in to this website. No agent access was granted.");
        actions.hidden = true;
        status.focus();
        window.location.replace("/owner/");
      }
    } catch (error) {
      if (error?.name === "NotAllowedError" || error?.name === "AbortError") {
        report("The browser did not complete the passkey prompt. You can try again.");
      } else if (register) {
        report("Passkey setup did not complete. Check the invitation and try again.");
      } else {
        report("Sign-in did not complete. Use the passkey for this Relay address and try again.");
      }
    } finally {
      busy = false;
      update();
      if (enrolled) loginButton.focus();
    }
  }

  login.addEventListener("submit", (event) => { event.preventDefault(); void work(false); });
  enroll.addEventListener("submit", (event) => { event.preventDefault(); void work(true); });
  update();
  if (!supported) report("Open this Relay HTTPS page in a browser that supports passkeys. There is no password sign-in.");
}



const signOut = document.getElementById("sign-out-button");
if (signOut && window.isSecureContext && window.top === window) {
  const status = document.getElementById("sign-out-status");
  signOut.disabled = false;
  signOut.addEventListener("click", async () => {
    if (signOut.disabled) return;
    signOut.disabled = true;
    try {
      await signOutOwner({fetcher: window.fetch.bind(window)});
      window.location.replace("/owner/");
    } catch {
      status.textContent = "Sign-out could not be confirmed. Try again.";
      signOut.disabled = false;
    }
  });
}
