// Passkey ceremonies for hatid's setup and sign-in pages.
//
// A form with data-passkey-flow="register" or "signin" is handled here. The form posts its fields
// as JSON to data-start, runs the browser's WebAuthn call, then posts the result to data-finish and
// follows the redirect the server returns. Binary fields travel as base64url, which the server's
// WebAuthn library expects. There is no inline script and no eval, so the page's CSP holds.
(function () {
  "use strict";

  var STATUS_ID = "status";

  function toBuffer(value) {
    var padded = value.replace(/-/g, "+").replace(/_/g, "/");
    padded += "=".repeat((4 - (padded.length % 4)) % 4);
    var binary = atob(padded);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function toBase64Url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    for (var i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeCreationOptions(options) {
    var key = options.publicKey;
    key.challenge = toBuffer(key.challenge);
    key.user.id = toBuffer(key.user.id);
    (key.excludeCredentials || []).forEach(function (credential) {
      credential.id = toBuffer(credential.id);
    });
    return options;
  }

  function decodeRequestOptions(options) {
    var key = options.publicKey;
    key.challenge = toBuffer(key.challenge);
    (key.allowCredentials || []).forEach(function (credential) {
      credential.id = toBuffer(credential.id);
    });
    // The server's challenge asks for conditional mediation, which waits for an autofill field.
    // This page has none, and the sign-in button should open the passkey picker at once, so the
    // request asks for modal ("required") mediation instead.
    options.mediation = "required";
    return options;
  }

  function encodeCredential(credential) {
    var response = credential.response;
    var encoded = {
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      extensions:
        typeof credential.getClientExtensionResults === "function"
          ? credential.getClientExtensionResults()
          : {},
      response: {},
    };
    ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"].forEach(
      function (name) {
        if (response[name]) {
          encoded.response[name] = toBase64Url(response[name]);
        }
      }
    );
    if (typeof response.getTransports === "function") {
      encoded.response.transports = response.getTransports();
    }
    if (credential.authenticatorAttachment) {
      encoded.authenticatorAttachment = credential.authenticatorAttachment;
    }
    return encoded;
  }

  function setStatus(form, text, busy) {
    var status = document.getElementById(STATUS_ID);
    if (status) {
      status.textContent = text;
    }
    form.querySelector("button[type=submit]").disabled = busy;
  }

  function describe(error) {
    if (error && error.name === "NotAllowedError") {
      return "The passkey prompt was cancelled or timed out. Try again.";
    }
    if (error && error.name === "InvalidStateError") {
      return "This passkey is already registered. Try again with a different authenticator.";
    }
    return (error && error.message) || "Something went wrong. Try again.";
  }

  function postJson(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(body),
    }).then(function (response) {
      return response.json().catch(function () {
        return {};
      }).then(function (data) {
        if (!response.ok) {
          throw new Error(data.error || "The server could not finish this step. Try again.");
        }
        return data;
      });
    });
  }

  // A local path on this site, or an absolute http(s) URL. The server sends the second only when a
  // completed sign-in finishes an authorization request, and then it is the client's callback that the
  // server validated against the client's registered redirect URIs.
  function safeRedirect(target) {
    if (typeof target === "string" && target.charAt(0) === "/" && target.charAt(1) !== "/") {
      return target;
    }
    if (typeof target === "string" && /^https?:\/\/[^\s\\]+$/.test(target)) {
      return target;
    }
    return "/";
  }

  function run(form) {
    var flow = form.dataset.passkeyFlow;
    var payload = {};
    new FormData(form).forEach(function (value, key) {
      payload[key] = value;
    });
    if (!window.PublicKeyCredential || !navigator.credentials) {
      setStatus(form, "This browser does not support passkeys.", false);
      return Promise.resolve();
    }
    setStatus(form, "Waiting for your passkey…", true);
    return postJson(form.dataset.start, payload)
      .then(function (started) {
        if (flow === "register") {
          return navigator.credentials
            .create(decodeCreationOptions(started.options))
            .then(function (credential) {
              return { started: started, credential: credential };
            });
        }
        return navigator.credentials
          .get(decodeRequestOptions(started.options))
          .then(function (credential) {
            return { started: started, credential: credential };
          });
      })
      .then(function (result) {
        return postJson(
          form.dataset.finish,
          Object.assign({}, payload, {
            ceremony_id: result.started.ceremony_id,
            credential: encodeCredential(result.credential),
          })
        );
      })
      .then(function (finished) {
        window.location.assign(safeRedirect(finished.redirect));
      })
      .catch(function (error) {
        setStatus(form, describe(error), false);
      });
  }

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement) || !form.dataset.passkeyFlow) {
      return;
    }
    event.preventDefault();
    run(form);
  });
})();
