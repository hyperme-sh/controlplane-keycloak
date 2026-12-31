<#import "template.ftl" as layout>
<@layout.registrationLayout displayInfo=false; section>
  <#if section == "header">
    Hypermesh Terms of Service
  <#elseif section == "form">
    <p>Read the <a href="https://hyperme.sh/terms" target="_blank" rel="noreferrer">Hypermesh Terms of Service</a>.</p>
    <p>By accepting, I agree to these terms and confirm that I am at least 18 years old.</p>
    <form id="hypermesh-terms" action="${url.loginAction}" method="post">
      <button type="submit" name="accept" value="yes">I agree and I'm at least 18</button>
      <button type="submit" name="cancel" value="yes">Decline</button>
    </form>
  </#if>
</@layout.registrationLayout>
