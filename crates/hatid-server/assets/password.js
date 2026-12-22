// Password and authenticator-app sign-in, setup and account changes for hatid's pages.
//
// Each password form sits in a section with data-password-section. Its body starts hidden in the HTML and
// this script shows it, so a page without JavaScript shows no password field. Only this script posts these
// forms, so their fields are sent as JSON and never as a URL.
//
// A form with data-password-flow="signin" posts { username, password, code, return_to } as JSON to
// data-finish and follows the redirect the server returns.
//
// A form with data-password-flow="setup" first asks the server for a setup key at data-start. The key is
// shown as text for manual entry in an authenticator app. The form then posts the password and the code to
// data-finish, with the ceremony the server issued. The ceremony ID is held in memory for this form only.
// Nothing here writes a password, a code or a key to a URL, to storage or to a cookie.
(function () {
  "use strict";

  /** The ceremony of each open setup, keyed by its form. It is kept in memory and never shown. */
  var ceremonies = new WeakMap();

  /** Shows the password bodies, which the HTML leaves hidden for pages without this script. */
  function reveal() {
    document.querySelectorAll("[data-password-body]").forEach(function (body) {
      body.hidden = false;
    });
  }

  /** The message for a failed request. Server answers carry a fixed message; anything else is a network fault. */
  function describe(error) {
    return error && error.status
      ? error.message
      : "Could not reach the server. Try again.";
  }

  /** POSTs `body` as JSON. A failed answer rejects with the server's fixed message and its status. */
  function postJson(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(body),
    }).then(function (response) {
      return response
        .json()
        .catch(function () {
          return {};
        })
        .then(function (data) {
          if (!response.ok) {
            var message =
              data && typeof data.error === "string"
                ? data.error
                : "The server could not finish this step. Try again.";
            var error = new Error(message);
            error.status = response.status;
            throw error;
          }
          return data;
        });
    });
  }

  /** A local path on this site, or an absolute http(s) URL the server validated. Anything else becomes "/". */
  function safeRedirect(target) {
    // Printable ASCII only, with no backslash: a browser reads "\" as "/", so "/\host" would leave the site.
    if (typeof target === "string" && /^\/(?![\/\\])[\x21-\x5b\x5d-\x7e]*$/.test(target)) {
      return target;
    }
    if (typeof target === "string" && /^https?:\/\/[\x21-\x5b\x5d-\x7e]+$/.test(target)) {
      return target;
    }
    return "/";
  }

  function sectionOf(element) {
    return element.closest("[data-password-section]");
  }

  function field(form, name) {
    var input = form.querySelector('[name="' + name + '"]');
    return input ? input.value : "";
  }

  /** Disables or enables every button in the section, and states what is happening in its status line. */
  function setBusy(section, busy, text) {
    var status = section.querySelector("[data-password-status]");
    if (status) {
      status.textContent = text || "";
    }
    section.querySelectorAll("button").forEach(function (button) {
      button.disabled = busy;
    });
  }

  /** The hidden token of an enrollment or recovery link, when the form carries one. Nothing else is sent. */
  function tokenOf(form) {
    var token = form.querySelector('input[name="token"]');
    return token ? { token: token.value } : {};
  }

  /** Groups a base32 key in fours, so it can be read and typed. The characters are unchanged. */
  function groupKey(key) {
    return String(key)
      .replace(/\s+/g, "")
      .replace(/(.{4})(?=.)/g, "$1 ");
  }

  function showKey(form, key) {
    form.querySelector("[data-password-key-text]").textContent = groupKey(key);
    form.querySelector("[data-password-key]").hidden = false;
    form.querySelector("[data-password-fields]").hidden = false;
    form.querySelector("[data-password-begin]").hidden = true;
  }

  /** Returns a setup form to its first state: no key shown, no password kept, and a new key to ask for. */
  function resetSetup(form) {
    ceremonies.delete(form);
    form.querySelector("[data-password-key-text]").textContent = "";
    form.querySelector("[data-password-key]").hidden = true;
    form.querySelector("[data-password-fields]").hidden = true;
    form.querySelector("[data-password-begin]").hidden = false;
    form.querySelector('[name="password"]').value = "";
    form.querySelector('[name="code"]').value = "";
  }

  function beginSetup(form) {
    var section = sectionOf(form);
    setBusy(section, true, "Getting your setup key…");
    postJson(form.dataset.start, tokenOf(form))
      .then(function (started) {
        ceremonies.set(form, started.ceremony_id);
        showKey(form, started.key);
        setBusy(
          section,
          false,
          "Add the key to your authenticator app, then enter your new password and the code it shows."
        );
        // The button that asked for the key is now hidden, so focus moves to the key, which the user reads first.
        form.querySelector("[data-password-key-text]").focus();
      })
      .catch(function (error) {
        setBusy(section, false, describe(error));
      });
  }

  function finishSetup(form) {
    var section = sectionOf(form);
    var ceremony = ceremonies.get(form);
    if (!ceremony) {
      setBusy(section, false, "Get a setup key first.");
      return;
    }
    var payload = Object.assign(tokenOf(form), {
      ceremony_id: ceremony,
      password: field(form, "password"),
      code: field(form, "code"),
    });
    setBusy(section, true, "Checking your password and code…");
    postJson(form.dataset.finish, payload)
      .then(function (done) {
        window.location.assign(safeRedirect(done.redirect));
      })
      .catch(function (error) {
        if (error.status === 410) {
          // The setup ended: it expired, or its attempts ran out. The link may still work for a new key.
          resetSetup(form);
          setBusy(section, false, error.message + " Get a new setup key to start again.");
          // The field that had focus is hidden now, so focus returns to the button that asks for a new key.
          form.querySelector("[data-password-begin]").focus();
          return;
        }
        // A wrong code or a password that breaks the rules keeps the key. Only the code is cleared.
        form.querySelector('[name="code"]').value = "";
        setBusy(section, false, describe(error));
        form.querySelector('[name="code"]').focus();
      });
  }

  function signIn(form) {
    var section = sectionOf(form);
    var payload = {
      username: field(form, "username"),
      password: field(form, "password"),
      code: field(form, "code"),
      return_to: field(form, "return_to"),
    };
    setBusy(section, true, "Signing in…");
    postJson(form.dataset.finish, payload)
      .then(function (done) {
        window.location.assign(safeRedirect(done.redirect));
      })
      .catch(function (error) {
        // A refused sign-in never keeps the password or the code on the page.
        form.querySelector('[name="password"]').value = "";
        form.querySelector('[name="code"]').value = "";
        setBusy(section, false, describe(error));
        form.querySelector('[name="password"]').focus();
      });
  }

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) {
      return;
    }
    var flow = form.dataset.passwordFlow;
    if (flow !== "signin" && flow !== "setup") {
      return;
    }
    event.preventDefault();
    if (flow === "signin") {
      signIn(form);
    } else {
      finishSetup(form);
    }
  });

  document.addEventListener("click", function (event) {
    if (!(event.target instanceof Element)) {
      return;
    }
    var begin = event.target.closest("[data-password-begin]");
    if (!begin) {
      return;
    }
    var form = begin.closest("form[data-password-flow='setup']");
    if (form) {
      beginSetup(form);
    }
  });

  reveal();
})();
