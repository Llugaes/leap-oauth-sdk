// The office page can forward sealed messages. Only the HTTPS popup opens them.
(() => {
  "use strict";

  function openWindow() {
    const name = "leap" + Array.from(crypto.getRandomValues(new Uint32Array(4))).join("");
    const popup = window.open("about:blank", name, "popup,width=560,height=720");
    return popup ? {popup, name} : null;
  }

  function askToOpen() {
    return new Promise((resolve, reject) => {
      const dialog = document.createElement("dialog");
      const button = document.createElement("button");
      button.textContent = "打开公司确认窗口";
      button.onclick = () => {
        const handle = openWindow();
        if (handle) {
          dialog.close();
          dialog.remove();
          resolve(handle);
        } else {
          button.textContent = "请允许此站点弹窗，然后重试";
        }
      };
      dialog.oncancel = () => {
        dialog.remove();
        reject(new Error("已取消确认"));
      };
      dialog.append(button);
      document.body.append(dialog);
      dialog.showModal();
    });
  }

  function exchange(peer, issuer, form, receive, deadline = Date.now() + 300000) {
    return new Promise((resolve, reject) => {
      let busy = false;
      let settled = false;
      const done = (error, response) => {
        if (settled) return;
        settled = true;
        window.removeEventListener("message", listener);
        clearInterval(timer);
        if (!peer.popup.closed) peer.popup.close();
        if (error) reject(error);
        else resolve(response);
      };
      const timer = setInterval(() => {
        if (!busy && (Date.now() >= deadline || peer.popup.closed)) {
          done(new Error("确认已取消或过期，请重试"));
        }
      }, 600);
      const listener = async event => {
        if (event.source !== peer.popup || event.origin !== issuer || settled || busy) return;
        busy = true;
        try {
          if (event.data?.type === "cancel") throw new Error("操作已取消");
          const result = await receive(event.data);
          if (result) done(null, result);
        } catch (error) {
          done(error);
        } finally {
          busy = false;
        }
      };
      window.addEventListener("message", listener);
      form.target = peer.name;
      form.submit();
    });
  }

  function login(form) {
    const note = document.querySelector('[role="status"]');
    const button = form.querySelector("button");
    const deadline = performance.timeOrigin + Number(form.dataset.ttl || 300) * 1000;
    const label = button.textContent;
    let active = null;
    const showExpired = () => {
      button.textContent = "重新开始登录";
      note.dataset.error = "";
      note.textContent = "本次登录已过期，请重新开始。";
    };
    const expiry = setTimeout(showExpired, Math.max(0, deadline - Date.now()));
    button.disabled = false;
    form.onsubmit = async event => {
      event.preventDefault();
      if (Date.now() >= deadline) {
        window.location.reload();
        return;
      }
      if (active) {
        if (!active.closed) active.focus();
        return;
      }
      try {
        const peer = openWindow();
        if (!peer) throw new Error("浏览器拦截了登录窗口。请允许本站弹窗后重试。");
        active = peer.popup;
        button.textContent = "返回公司登录窗口";
        button.setAttribute("aria-busy", "true");
        delete note.dataset.error;
        note.textContent = "请保留本页，在公司登录窗口中继续。完成后自动返回。";
        const proof = await exchange(peer, new URL(form.action).origin, form, message => {
          if (message?.type === "login" && typeof message.assertion === "string") return message.assertion;
        }, deadline);
        clearTimeout(expiry);
        button.disabled = true;
        button.textContent = "正在返回站点";
        note.textContent = "验证完成，正在登录。";
        form.action = "/auth/callback";
        form.target = "_self";
        const input = form.querySelector("input");
        input.name = "assertion";
        input.value = proof;
        form.submit();
      } catch (error) {
        active = null;
        button.disabled = false;
        button.removeAttribute("aria-busy");
        button.textContent = label;
        note.dataset.error = "";
        note.textContent = error.message;
        if (Date.now() >= deadline) showExpired();
      }
    };
  }

  async function run(send, initialResponse) {
    const first = initialResponse || await send(null);
    if (first.status !== 428) return first;
    const {relay} = await first.json();
    if (!relay || new URL(relay.issuer).origin !== relay.issuer || !relay.issuer.startsWith("https://")) {
      throw new Error("确认窗口配置无效");
    }
    const peer = openWindow() || await askToOpen();
    const form = document.createElement("form");
    form.method = "POST";
    form.action = relay.issuer + "/api/identity/relay/action";
    const input = document.createElement("input");
    input.name = "intent";
    input.value = relay.intent;
    input.type = "hidden";
    form.append(input);
    document.body.append(form);
    let response, delivery;
    try {
      return await exchange(peer, relay.issuer, form, async message => {
        if (message?.type === "approved" && !response && typeof message.grant === "string") {
          response = await send(message.grant);
          if (!response.ok || !response.headers.get("content-type")?.includes("application/json")) return response;
          delivery = await response.clone().json();
          if (!delivery?.delivery) return response;
          peer.popup.postMessage({type:"sealed", payload:delivery.delivery}, relay.issuer);
        }
        if (message?.type === "received" && delivery?.delivery) {
          if (message.receipt) {
            const result = await send({id:delivery.id, receipt:message.receipt});
            if (!result.ok) return result;
          }
          return response;
        }
      });
    } finally {
      form.remove();
    }
  }

  window.LeapRelay = Object.freeze({login, run});
})();
