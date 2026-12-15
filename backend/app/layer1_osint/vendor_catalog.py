"""Curated third-party vendor catalog: registrable domain -> (display name, category) (#12).

Keys are ICANN registrable domains, exactly as ``base.registrable_domain`` produces vendor
keys (the private public-suffix section is not used, so ``bucket.s3.amazonaws.com`` maps
to ``amazonaws.com``). Categories are ``VendorCategory`` values. A domain that serves
several purposes gets the category of its most common role for a bank's web estate; the
discovery method and edge type still say how the dependency was found.

Unknown domains are not guessed: callers fall back to their own method-based default.
"""

from __future__ import annotations

import re

from app.schemas.nodes import VendorCategory

C = VendorCategory

VENDORS: dict[str, tuple[str, VendorCategory]] = {
    # --- CDN, edge and WAF ---------------------------------------------------------------
    "cloudflare.com": ("Cloudflare", C.CDN),
    "cloudflare.net": ("Cloudflare", C.CDN),
    "akamai.com": ("Akamai", C.CDN),
    "akamaiedge.net": ("Akamai", C.CDN),
    "akamaized.net": ("Akamai", C.CDN),
    "akamaitechnologies.com": ("Akamai", C.CDN),
    "edgekey.net": ("Akamai", C.CDN),
    "edgesuite.net": ("Akamai", C.CDN),
    "akamaihd.net": ("Akamai", C.CDN),
    "cloudfront.net": ("Amazon CloudFront", C.CDN),
    "fastly.com": ("Fastly", C.CDN),
    "fastly.net": ("Fastly", C.CDN),
    "fastlylb.net": ("Fastly", C.CDN),
    "azureedge.net": ("Azure CDN", C.CDN),
    "azurefd.net": ("Azure Front Door", C.CDN),
    "b-cdn.net": ("bunny.net", C.CDN),
    "stackpathdns.com": ("StackPath", C.CDN),
    "cdn77.org": ("CDN77", C.CDN),
    "edgecastcdn.net": ("Edgecast", C.CDN),
    "llnwd.net": ("Edgio (Limelight)", C.CDN),
    "gstatic.com": ("Google Static Content", C.CDN),
    "imperva.com": ("Imperva", C.OTHER),
    "incapdns.net": ("Imperva", C.OTHER),
    "sucuri.net": ("Sucuri", C.OTHER),
    # --- Public JavaScript library CDNs -------------------------------------------------
    "jquery.com": ("jQuery CDN", C.OPEN_SOURCE),
    "jsdelivr.net": ("jsDelivr", C.OPEN_SOURCE),
    "unpkg.com": ("unpkg", C.OPEN_SOURCE),
    "cdnjs.cloudflare.com": ("cdnjs", C.OPEN_SOURCE),  # special-cased key, see HttpObservationBuilder
    "bootstrapcdn.com": ("BootstrapCDN", C.OPEN_SOURCE),
    "skypack.dev": ("Skypack", C.OPEN_SOURCE),
    "esm.sh": ("esm.sh", C.OPEN_SOURCE),
    "jspm.io": ("JSPM", C.OPEN_SOURCE),
    "polyfill.io": ("polyfill.io", C.OPEN_SOURCE),
    # --- Analytics, tag management and marketing ----------------------------------------
    "googletagmanager.com": ("Google Tag Manager", C.ANALYTICS),
    "google-analytics.com": ("Google Analytics", C.ANALYTICS),
    "doubleclick.net": ("Google Marketing Platform", C.ANALYTICS),
    "googleadservices.com": ("Google Ads", C.ANALYTICS),
    "hotjar.com": ("Hotjar", C.ANALYTICS),
    "segment.com": ("Segment", C.ANALYTICS),
    "segment.io": ("Segment", C.ANALYTICS),
    "mixpanel.com": ("Mixpanel", C.ANALYTICS),
    "amplitude.com": ("Amplitude", C.ANALYTICS),
    "heapanalytics.com": ("Heap", C.ANALYTICS),
    "fullstory.com": ("FullStory", C.ANALYTICS),
    "clarity.ms": ("Microsoft Clarity", C.ANALYTICS),
    "quantserve.com": ("Quantcast", C.ANALYTICS),
    "matomo.cloud": ("Matomo Cloud", C.ANALYTICS),
    "plausible.io": ("Plausible", C.ANALYTICS),
    "optimizely.com": ("Optimizely", C.ANALYTICS),
    "adobedtm.com": ("Adobe Experience Platform Launch", C.ANALYTICS),
    "omtrdc.net": ("Adobe Analytics", C.ANALYTICS),
    "demdex.net": ("Adobe Audience Manager", C.ANALYTICS),
    "facebook.net": ("Meta Pixel", C.ANALYTICS),
    "licdn.com": ("LinkedIn Insight", C.ANALYTICS),
    "ads-twitter.com": ("X (Twitter) Ads", C.ANALYTICS),
    "mouseflow.com": ("Mouseflow", C.ANALYTICS),
    "crazyegg.com": ("Crazy Egg", C.ANALYTICS),
    "webengage.com": ("WebEngage", C.ANALYTICS),
    "moengage.com": ("MoEngage", C.ANALYTICS),
    "clevertap.com": ("CleverTap", C.ANALYTICS),
    "adjust.com": ("Adjust", C.ANALYTICS),
    "appsflyer.com": ("AppsFlyer", C.ANALYTICS),
    "branch.io": ("Branch", C.ANALYTICS),
    # --- Monitoring and error tracking ---------------------------------------------------
    "newrelic.com": ("New Relic", C.MONITORING),
    "nr-data.net": ("New Relic", C.MONITORING),
    "sentry.io": ("Sentry", C.MONITORING),
    "sentry-cdn.com": ("Sentry", C.MONITORING),
    "datadoghq.com": ("Datadog", C.MONITORING),
    "datadoghq.eu": ("Datadog", C.MONITORING),
    "dynatrace.com": ("Dynatrace", C.MONITORING),
    "appdynamics.com": ("AppDynamics", C.MONITORING),
    "bugsnag.com": ("Bugsnag", C.MONITORING),
    "logrocket.com": ("LogRocket", C.MONITORING),
    "raygun.io": ("Raygun", C.MONITORING),
    "pingdom.net": ("Pingdom", C.MONITORING),
    "statuspage.io": ("Atlassian Statuspage", C.MONITORING),
    "uptimerobot.com": ("UptimeRobot", C.MONITORING),
    "elastic-cloud.com": ("Elastic Cloud", C.MONITORING),
    # --- Payments --------------------------------------------------------------------------
    "stripe.com": ("Stripe", C.PAYMENT),
    "stripe.network": ("Stripe", C.PAYMENT),
    "razorpay.com": ("Razorpay", C.PAYMENT),
    "paypal.com": ("PayPal", C.PAYMENT),
    "paypalobjects.com": ("PayPal", C.PAYMENT),
    "braintreegateway.com": ("Braintree", C.PAYMENT),
    "adyen.com": ("Adyen", C.PAYMENT),
    "checkout.com": ("Checkout.com", C.PAYMENT),
    "worldpay.com": ("Worldpay", C.PAYMENT),
    "paytm.com": ("Paytm", C.PAYMENT),
    "paytm.in": ("Paytm", C.PAYMENT),
    "phonepe.com": ("PhonePe", C.PAYMENT),
    "payu.in": ("PayU", C.PAYMENT),
    "ccavenue.com": ("CCAvenue", C.PAYMENT),
    "billdesk.com": ("BillDesk", C.PAYMENT),
    "cashfree.com": ("Cashfree Payments", C.PAYMENT),
    "juspay.in": ("Juspay", C.PAYMENT),
    "cybersource.com": ("Cybersource", C.PAYMENT),
    "authorize.net": ("Authorize.net", C.PAYMENT),
    "squareup.com": ("Square", C.PAYMENT),
    "klarna.com": ("Klarna", C.PAYMENT),
    "npci.org.in": ("NPCI", C.PAYMENT),
    # --- Identity and single sign-on ------------------------------------------------------
    "microsoftonline.com": ("Microsoft Entra ID", C.AUTH_SSO),
    "b2clogin.com": ("Azure AD B2C", C.AUTH_SSO),
    "okta.com": ("Okta", C.AUTH_SSO),
    "oktacdn.com": ("Okta", C.AUTH_SSO),
    "oktapreview.com": ("Okta", C.AUTH_SSO),
    "auth0.com": ("Auth0", C.AUTH_SSO),
    "onelogin.com": ("OneLogin", C.AUTH_SSO),
    "pingidentity.com": ("Ping Identity", C.AUTH_SSO),
    "pingone.com": ("Ping Identity", C.AUTH_SSO),
    "duosecurity.com": ("Duo Security", C.AUTH_SSO),
    "amazoncognito.com": ("Amazon Cognito", C.AUTH_SSO),
    "forgerock.com": ("ForgeRock", C.AUTH_SSO),
    "forgerock.io": ("ForgeRock", C.AUTH_SSO),
    "jumpcloud.com": ("JumpCloud", C.AUTH_SSO),
    "cyberark.cloud": ("CyberArk Identity", C.AUTH_SSO),
    # --- Email delivery and security ------------------------------------------------------
    "outlook.com": ("Microsoft 365 (Exchange Online)", C.EMAIL),
    "mimecast.com": ("Mimecast", C.EMAIL),
    "proofpoint.com": ("Proofpoint", C.EMAIL),
    "pphosted.com": ("Proofpoint", C.EMAIL),
    "ppe-hosted.com": ("Proofpoint Essentials", C.EMAIL),
    "messagelabs.com": ("Broadcom Email Security", C.EMAIL),
    "barracudanetworks.com": ("Barracuda Email Protection", C.EMAIL),
    "sendgrid.net": ("Twilio SendGrid", C.EMAIL),
    "sendgrid.com": ("Twilio SendGrid", C.EMAIL),
    "mailgun.org": ("Mailgun", C.EMAIL),
    "mailgun.net": ("Mailgun", C.EMAIL),
    "amazonses.com": ("Amazon SES", C.EMAIL),
    "mailchimp.com": ("Mailchimp", C.EMAIL),
    "mcsv.net": ("Mailchimp", C.EMAIL),
    "mandrillapp.com": ("Mailchimp Transactional", C.EMAIL),
    "sparkpostmail.com": ("SparkPost", C.EMAIL),
    "postmarkapp.com": ("Postmark", C.EMAIL),
    "mailjet.com": ("Mailjet", C.EMAIL),
    "sendinblue.com": ("Brevo", C.EMAIL),
    "brevo.com": ("Brevo", C.EMAIL),
    "netcorecloud.net": ("Netcore Cloud", C.EMAIL),
    "pepipost.com": ("Netcore Pepipost", C.EMAIL),
    "zoho.com": ("Zoho", C.EMAIL),
    "zoho.in": ("Zoho", C.EMAIL),
    # --- DNS hosting ---------------------------------------------------------------------
    "nsone.net": ("NS1", C.DNS),
    "ultradns.com": ("Vercara UltraDNS", C.DNS),
    "ultradns.net": ("Vercara UltraDNS", C.DNS),
    "dnsmadeeasy.com": ("DNS Made Easy", C.DNS),
    "dynect.net": ("Oracle Dyn", C.DNS),
    "domaincontrol.com": ("GoDaddy DNS", C.DNS),
    "registrar-servers.com": ("Namecheap DNS", C.DNS),
    "cloudns.net": ("ClouDNS", C.DNS),
    "he.net": ("Hurricane Electric DNS", C.DNS),
    "googledomains.com": ("Google Cloud DNS", C.DNS),
    # --- Cloud hosting and platforms -----------------------------------------------------
    "amazonaws.com": ("Amazon Web Services", C.CLOUD),
    "elasticbeanstalk.com": ("AWS Elastic Beanstalk", C.CLOUD),
    "awsapprunner.com": ("AWS App Runner", C.CLOUD),
    "azurewebsites.net": ("Azure App Service", C.CLOUD),
    "azurestaticapps.net": ("Azure Static Web Apps", C.CLOUD),
    "cloudapp.net": ("Microsoft Azure", C.CLOUD),
    "azure.com": ("Microsoft Azure", C.CLOUD),
    "windows.net": ("Microsoft Azure", C.CLOUD),
    "trafficmanager.net": ("Azure Traffic Manager", C.CLOUD),
    "microsoft.com": ("Microsoft", C.CLOUD),
    "google.com": ("Google", C.CLOUD),
    "appspot.com": ("Google App Engine", C.CLOUD),
    "googleusercontent.com": ("Google Cloud", C.CLOUD),
    "run.app": ("Google Cloud Run", C.CLOUD),
    "firebaseapp.com": ("Firebase Hosting", C.CLOUD),
    "web.app": ("Firebase Hosting", C.CLOUD),
    "oraclecloud.com": ("Oracle Cloud", C.CLOUD),
    "digitaloceanspaces.com": ("DigitalOcean Spaces", C.CLOUD),
    "ondigitalocean.app": ("DigitalOcean App Platform", C.CLOUD),
    "herokuapp.com": ("Heroku", C.CLOUD),
    "vercel.app": ("Vercel", C.CLOUD),
    "netlify.app": ("Netlify", C.CLOUD),
    "pages.dev": ("Cloudflare Pages", C.CLOUD),
    "github.io": ("GitHub Pages", C.CLOUD),
    "shopify.com": ("Shopify", C.CLOUD),
    "wpengine.com": ("WP Engine", C.CLOUD),
    # --- CRM, support and customer messaging ---------------------------------------------
    "salesforce.com": ("Salesforce", C.CRM),
    "force.com": ("Salesforce", C.CRM),
    "salesforceliveagent.com": ("Salesforce", C.CRM),
    "hubspot.com": ("HubSpot", C.CRM),
    "hs-scripts.com": ("HubSpot", C.CRM),
    "hsforms.net": ("HubSpot", C.CRM),
    "hs-analytics.net": ("HubSpot", C.CRM),
    "zendesk.com": ("Zendesk", C.CRM),
    "zdassets.com": ("Zendesk", C.CRM),
    "freshworks.com": ("Freshworks", C.CRM),
    "freshdesk.com": ("Freshdesk", C.CRM),
    "freshchat.com": ("Freshchat", C.CRM),
    "intercom.io": ("Intercom", C.CRM),
    "intercomcdn.com": ("Intercom", C.CRM),
    "drift.com": ("Drift", C.CRM),
    "livechatinc.com": ("LiveChat", C.CRM),
    "tawk.to": ("tawk.to", C.CRM),
    "crisp.chat": ("Crisp", C.CRM),
    "leadsquared.com": ("LeadSquared", C.CRM),
    "yellow.ai": ("Yellow.ai", C.CRM),
    "haptik.ai": ("Haptik", C.CRM),
    # --- HR and recruiting -----------------------------------------------------------------
    "workday.com": ("Workday", C.HR),
    "myworkdayjobs.com": ("Workday", C.HR),
    "successfactors.com": ("SAP SuccessFactors", C.HR),
    "sapsf.com": ("SAP SuccessFactors", C.HR),
    "greenhouse.io": ("Greenhouse", C.HR),
    "lever.co": ("Lever", C.HR),
    "bamboohr.com": ("BambooHR", C.HR),
    "darwinbox.com": ("Darwinbox", C.HR),
    "keka.com": ("Keka", C.HR),
    "adp.com": ("ADP", C.HR),
    "icims.com": ("iCIMS", C.HR),
    "smartrecruiters.com": ("SmartRecruiters", C.HR),
    # --- External APIs and communication platforms --------------------------------------
    "googleapis.com": ("Google APIs", C.EXTERNAL_API),
    "twilio.com": ("Twilio", C.EXTERNAL_API),
    "gupshup.io": ("Gupshup", C.EXTERNAL_API),
    "exotel.com": ("Exotel", C.EXTERNAL_API),
    "msg91.com": ("MSG91", C.EXTERNAL_API),
    "mapbox.com": ("Mapbox", C.EXTERNAL_API),
    "openai.com": ("OpenAI", C.EXTERNAL_API),
    # --- Other SaaS, consent, captcha and collaboration ------------------------------------
    "atlassian.com": ("Atlassian", C.OTHER),
    "atlassian.net": ("Atlassian", C.OTHER),
    "docusign.com": ("DocuSign", C.OTHER),
    "docusign.net": ("DocuSign", C.OTHER),
    "zoom.us": ("Zoom", C.OTHER),
    "slack.com": ("Slack", C.OTHER),
    "facebook.com": ("Meta", C.OTHER),
    "apple.com": ("Apple", C.OTHER),
    "adobe.com": ("Adobe", C.OTHER),
    "github.com": ("GitHub", C.OTHER),
    "gitlab.com": ("GitLab", C.OTHER),
    "youtube.com": ("YouTube", C.OTHER),
    "vimeo.com": ("Vimeo", C.OTHER),
    "hcaptcha.com": ("hCaptcha", C.OTHER),
    "recaptcha.net": ("Google reCAPTCHA", C.OTHER),
    "onetrust.com": ("OneTrust", C.OTHER),
    "cookielaw.org": ("OneTrust", C.OTHER),
    "trustarc.com": ("TrustArc", C.OTHER),
    "cookiebot.com": ("Cookiebot", C.OTHER),
}

#: Vendors whose registrable domain varies, e.g. Route 53 name servers on ``awsdns-<n>.<tld>``.
PATTERNS: tuple[tuple[re.Pattern[str], str, VendorCategory], ...] = (
    (re.compile(r"^awsdns-\d+\.(?:com|net|org|co\.uk)$"), "Amazon Route 53", C.DNS),
    (re.compile(r"^azure-dns\.(?:com|net|org|info)$"), "Azure DNS", C.DNS),
)


def lookup(domain: str) -> tuple[str, VendorCategory] | None:
    """(name, category) for a vendor key, or None when the catalog does not know it."""
    key = (domain or "").strip().lower().rstrip(".")
    if key in VENDORS:
        return VENDORS[key]
    for pattern, name, category in PATTERNS:
        if pattern.match(key):
            return name, category
    return None


def vendor_props(domain: str, method: str, default_category: str | None = "other") -> dict[str, object]:
    """ThirdPartyVendor properties: catalog name and category when known, otherwise the caller's
    default category (or none, when ``default_category`` is None) and no invented name."""
    found = lookup(domain)
    props: dict[str, object] = {"discovered_via": [method]}
    if found:
        props["name"], props["category"] = found[0], found[1].value
    else:
        props["name"] = domain
        if default_category is not None:
            props["category"] = default_category
    return props
