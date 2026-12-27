// Mirror of backend/app/demo_presets.py for instant Offline Demo Replay while backend wakes up.
export const FALLBACK_DEMO_PRESETS = [
  {
    id: "upi-safe-swiggy",
    title: "Swiggy Verified Merchant QR",
    description:
      "Legitimate food order QR with verified merchant category code (MCC 5812).",
    category: "UPI",
    target: "swiggy@icici",
    risk_score: 10,
    verdict: "SAFE",
    extracted_data: {
      action: "pay",
      pa: "swiggy@icici",
      pa_user: "swiggy",
      pa_psp: "icici",
      pn: "Swiggy",
      am: "249",
      mc: "5812",
      cu: "INR",
      tn: "Order #SWG-84920",
      mam: null,
      has_valid_mc: true,
      raw_uri:
        "upi://pay?pa=swiggy@icici&pn=Swiggy&am=249&cu=INR&mc=5812&tn=Order%20%23SWG-84920",
    },
    flags: [
      {
        rule: "PREFILLED_AMOUNT_NOTICE",
        points: 10,
        severity: "LOW",
        evidence:
          "Pre-filled amount (249) with MCC 5812; confirm amount before paying.",
      },
    ],
  },
  {
    id: "upi-danger-sbi-kyc",
    title: "SBI KYC Refund Collect Scam",
    description:
      "Fake SBI KYC collect request designed to debit Rs. 4,999 under a refund pretext.",
    category: "UPI",
    target: "sbi.kyc.help@ybl",
    risk_score: 100,
    verdict: "DANGER",
    extracted_data: {
      action: "collect",
      pa: "sbi.kyc.help@ybl",
      pa_user: "sbi.kyc.help",
      pa_psp: "ybl",
      pn: "SBI KYC Refund",
      am: "4999",
      mc: null,
      cu: "INR",
      tn: "Instant KYC Refund Claim",
      mam: "4999",
      has_valid_mc: false,
      raw_uri:
        "upi://collect?pa=sbi.kyc.help@ybl&pn=SBI%20KYC%20Refund&am=4999&mam=4999&cu=INR",
    },
    flags: [
      {
        rule: "COLLECT_OR_MANDATE_INTENT",
        points: 45,
        severity: "CRITICAL",
        evidence:
          "URI uses 'upi://collect', which can trigger pull or recurring debits.",
      },
      {
        rule: "LURE_SOCIAL_ENGINEERING",
        points: 35,
        severity: "HIGH",
        evidence: "Deceptive lure terms (kyc, refund) found in payment QR.",
      },
      {
        rule: "BRAND_IMPERSONATION",
        points: 35,
        severity: "HIGH",
        evidence:
          "Possible impersonation of sbi: no verified merchant category code (mc); suspicious digits or support/official modifier in handle.",
      },
      {
        rule: "PREFILLED_PAYMENT_TRAP",
        points: 25,
        severity: "MEDIUM",
        evidence:
          "Pre-filled amount (4999) on unverified VPA without merchant code.",
      },
    ],
  },
  {
    id: "url-safe-irctc",
    title: "Official IRCTC Portal",
    description:
      "Legitimate Indian Railways booking portal over HTTPS with established domain age.",
    category: "URL",
    target: "https://www.irctc.co.in/nget/train-search",
    risk_score: 0,
    verdict: "SAFE",
    extracted_data: {
      initial_url: "https://www.irctc.co.in/nget/train-search",
      final_url: "https://www.irctc.co.in/nget/train-search",
      redirect_hops: 0,
      redirect_chain: [],
      redirect_limit_exceeded: false,
      registered_domain: "irctc.co.in",
      subdomain: "www",
      tld: ".co.in",
      resolved_ips: ["103.251.40.10"],
      is_official_domain: true,
      matched_brand: null,
      status_code: 200,
      content_type: "text/html; charset=utf-8",
      content_disposition: null,
      page_title: "IRCTC Next Generation eTicketing System",
      detected_form_fields: [],
      whois_status: "ok",
      domain_created_at: "2002-04-12T00:00:00+00:00",
      domain_age_days: 8900,
      fetch_status: "ok",
    },
    flags: [],
  },
  {
    id: "url-danger-sbi-phish",
    title: "SBI YONO KYC Phishing Redirect",
    description:
      "Shortened HTTP link redirecting to newly registered .xyz phishing page harvesting MPIN & OTP.",
    category: "URL",
    target: "http://bit.ly/sbi-yono-kyc-99",
    risk_score: 100,
    verdict: "DANGER",
    extracted_data: {
      initial_url: "http://bit.ly/sbi-yono-kyc-99",
      final_url: "https://sbi-yono-kyc-update.xyz/verify-otp",
      redirect_hops: 2,
      redirect_chain: [
        {
          status: 301,
          from: "http://bit.ly/sbi-yono-kyc-99",
          to: "https://sbi-yono-kyc-update.xyz/",
        },
        {
          status: 302,
          from: "https://sbi-yono-kyc-update.xyz/",
          to: "https://sbi-yono-kyc-update.xyz/verify-otp",
        },
      ],
      redirect_limit_exceeded: false,
      registered_domain: "sbi-yono-kyc-update.xyz",
      subdomain: null,
      tld: ".xyz",
      resolved_ips: ["185.199.108.153"],
      is_official_domain: false,
      matched_brand: "sbi",
      status_code: 200,
      content_type: "text/html; charset=utf-8",
      content_disposition: null,
      page_title: "SBI YONO KYC Verification",
      detected_form_fields: [
        "input[type=password] (mpin)",
        "otp (user_otp)",
        "pan (pan_number)",
      ],
      whois_status: "ok",
      domain_created_at: "2026-12-01T00:00:00+00:00",
      domain_age_days: 10,
      fetch_status: "ok",
    },
    flags: [
      {
        rule: "BRAND_TYPOSQUATTING",
        points: 40,
        severity: "CRITICAL",
        evidence:
          "Exact brand token 'sbi' used on non-official domain 'sbi-yono-kyc-update.xyz'",
      },
      {
        rule: "CREDENTIAL_HARVESTING_FORM",
        points: 45,
        severity: "CRITICAL",
        evidence:
          "Sensitive credential/OTP/banking inputs detected on untrusted domain: input[type=password] (mpin), otp (user_otp), pan (pan_number).",
      },
      {
        rule: "SUSPICIOUS_TLD",
        points: 25,
        severity: "HIGH",
        evidence:
          "High-abuse top-level domain '.xyz' detected on 'sbi-yono-kyc-update.xyz'.",
      },
      {
        rule: "NEWLY_REGISTERED_DOMAIN",
        points: 25,
        severity: "HIGH",
        evidence:
          "Domain 'sbi-yono-kyc-update.xyz' was registered only 10 days ago (< 90 days).",
      },
      {
        rule: "URL_SHORTENER",
        points: 15,
        severity: "MEDIUM",
        evidence: "Uses URL shortener (bit.ly) that masks destination.",
      },
      {
        rule: "NO_HTTPS_TLS",
        points: 15,
        severity: "MEDIUM",
        evidence: "Connection uses unencrypted http:// without TLS protection.",
      },
    ],
  },
  {
    id: "apk-safe-bhim",
    title: "BHIM Official UPI APK",
    description:
      "Clean static baseline APK with expected NPCI package ID and zero spyware permissions. (Synthetic demo fixture.)",
    category: "APK",
    target: "BHIM_v3.8.apk (in.org.npci.upiapp)",
    risk_score: 0,
    verdict: "SAFE",
    extracted_data: {
      filename: "BHIM_v3.8.apk",
      file_size: 18432100,
      sha256:
        "45a34b5c0393976fe685cc66bed5d092e251070e96171ff2ea6e0dada80a03bc",
      package_name: "in.org.npci.upiapp",
      app_name: "BHIM",
      version_name: "3.8.1",
      permissions: [
        "android.permission.INTERNET",
        "android.permission.CAMERA",
        "android.permission.ACCESS_NETWORK_STATE",
      ],
      high_risk_permissions: [],
      dex_files_scanned: ["classes.dex"],
      telegram_urls: [],
      discord_webhooks: [],
      suspicious_urls: ["https://www.npci.org.in/"],
    },
    flags: [],
  },
  {
    id: "apk-danger-rto-challan",
    title: "RTO e-Challan Telegram Stealer APK",
    description:
      "Malicious APK shared via WhatsApp requesting SMS/Accessibility access and exfiltrating to Telegram. (Synthetic demo fixture.)",
    category: "APK",
    target: "RTO_eChallan_Update.apk (com.rto.challan.update)",
    risk_score: 100,
    verdict: "DANGER",
    extracted_data: {
      filename: "RTO_eChallan_Update.apk",
      file_size: 4829184,
      sha256:
        "e5b74333b7f1c605d0e64cef5cf0d0d4642962db86cd0afd25b627eeee6891e1",
      package_name: "com.rto.challan.update",
      app_name: "Parivahan eChallan",
      version_name: "1.0",
      permissions: [
        "android.permission.INTERNET",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.REQUEST_INSTALL_PACKAGES",
      ],
      high_risk_permissions: [
        "READ_SMS",
        "RECEIVE_SMS",
        "BIND_ACCESSIBILITY_SERVICE",
        "REQUEST_INSTALL_PACKAGES",
      ],
      dex_files_scanned: ["classes.dex"],
      telegram_urls: [
        "https://api.telegram.org/bot7123456:AAFakeToken/sendMessage",
      ],
      discord_webhooks: [],
      suspicious_urls: ["http://185.220.101.4/collect"],
    },
    flags: [
      {
        rule: "PERMISSION_BIND_ACCESSIBILITY_SERVICE",
        points: 35,
        severity: "CRITICAL",
        evidence:
          "Requests Accessibility Service binding, enabling screen scraping and automated UI clicks. (declared 'android.permission.BIND_ACCESSIBILITY_SERVICE').",
      },
      {
        rule: "PERMISSION_READ_SMS",
        points: 25,
        severity: "HIGH",
        evidence:
          "Requests READ_SMS, allowing interception of banking OTPs and alerts. (declared 'android.permission.READ_SMS').",
      },
      {
        rule: "PERMISSION_RECEIVE_SMS",
        points: 25,
        severity: "HIGH",
        evidence:
          "Requests RECEIVE_SMS, allowing silent background interception of incoming SMS. (declared 'android.permission.RECEIVE_SMS').",
      },
      {
        rule: "PERMISSION_REQUEST_INSTALL_PACKAGES",
        points: 20,
        severity: "HIGH",
        evidence:
          "Requests REQUEST_INSTALL_PACKAGES, enabling installation of secondary dropper APKs. (declared 'android.permission.REQUEST_INSTALL_PACKAGES').",
      },
      {
        rule: "DEX_TELEGRAM_API",
        points: 40,
        severity: "CRITICAL",
        evidence:
          "Hardcoded Telegram Bot API reference(s) in DEX (classes.dex): https://api.telegram.org/bot7123456:AAFakeToken/sendMessage.",
      },
      {
        rule: "DEX_SUSPICIOUS_URLS",
        points: 25,
        severity: "HIGH",
        evidence:
          "Suspicious/cleartext URL(s) embedded in DEX: http://185.220.101.4/collect.",
      },
    ],
  },
];
