document.addEventListener("DOMContentLoaded", () => {
  const wallet = window.ethereum;
  const confirmation = document.getElementById("siwe-confirm");
  const pending = "s3rch.siwe.pending";
  async function sign() {
    const address = confirmation.dataset.address;
    const expected = sessionStorage.getItem(pending);
    sessionStorage.removeItem(pending);
    if (address.toLowerCase() !== expected) throw Error("Sign-in changed");
    const message = document.getElementById("siwe-message").textContent;
    const hex = Array.from(new TextEncoder().encode(message), byte => byte.toString(16).padStart(2, "0")).join("");
    confirmation.elements.signature.value = await wallet.request({
      method: "personal_sign", params: ["0x" + hex, address]
    });
    confirmation.submit();
  }
  if (confirmation) {
    sign().catch(() => {
      document.getElementById("siwe-status").textContent = "Signature unavailable. Return to sign-in to try again.";
    });
    return;
  }
  const login = document.getElementById("kc-form-login");
  if (!login || !wallet?.request) return;
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Sign in with Ethereum";
  button.className = document.getElementById("kc-login")?.className || "";
  const status = document.createElement("p");
  status.setAttribute("role", "status");
  login.after(button, status);
  button.addEventListener("click", async () => {
    button.disabled = true;
    status.textContent = "";
    try {
      const [address] = await wallet.request({ method: "eth_requestAccounts" });
      if (await wallet.request({ method: "eth_chainId" }) !== "0x1") {
        status.textContent = "Switch your wallet to Ethereum mainnet and try again.";
        return;
      }
      sessionStorage.setItem(pending, address.toLowerCase());
      const form = document.createElement("form");
      form.method = "post";
      form.action = login.action;
      for (const [name, value] of Object.entries({ siwe: "begin", address })) {
        const input = document.createElement("input");
        input.type = "hidden";
        input.name = name;
        input.value = value;
        form.append(input);
      }
      document.body.append(form);
      form.submit();
    } catch {
      status.textContent = "Wallet unavailable. Reconnect and try again.";
    } finally {
      button.disabled = false;
    }
  });
});
