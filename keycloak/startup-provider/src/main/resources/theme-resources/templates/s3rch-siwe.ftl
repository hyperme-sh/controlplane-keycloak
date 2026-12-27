<#import "template.ftl" as layout>
<@layout.registrationLayout displayInfo=false; section>
  <#if section == "header">
    Sign in with Ethereum
  <#elseif section == "form">
    <p>Review the sign-in request in your wallet. No transaction or account link is requested.</p>
    <form id="siwe-confirm" action="${url.loginAction}" method="post" data-address="${walletAddress}">
      <pre id="siwe-message" dir="ltr">${messageText}</pre>
      <input type="hidden" name="siwe" value="finish">
      <input type="hidden" name="signature">
      <p role="status" id="siwe-status">Waiting for your signature…</p>
      <a href="${url.loginRestartFlowUrl}">Return to sign-in</a>
    </form>
    <script src="${url.resourcesPath}/js/s3rch-siwe.js" defer></script>
  </#if>
</@layout.registrationLayout>
