import { SampleEmail } from '../types';

export const SAMPLE_EMAILS: SampleEmail[] = [
  {
    id: 'sample-1',
    title: 'Urgent Account Suspension Notice',
    category: 'Phishing',
    sender: 'security-alert@support-verify-auth99.com',
    subject: 'URGENT: Your Account Will Be Suspended Within 24 Hours',
    rawHeaders: `From: "Account Security Center" <security-alert@support-verify-auth99.com>
Reply-To: verify-drop@fast-mail-relay.xyz
Return-Path: <bounce@mailer99.support-verify-auth99.com>
Authentication-Results: mx.mailguard.local; spf=fail smtp.mailfrom=support-verify-auth99.com; dkim=none; dmarc=fail
Received: from unknown (185.220.101.44) by mx.mailguard.local with ESMTP
Message-ID: <928471928@bulk-mailer.xyz>
X-Mailer: PHPMailer 6.5`,
    body: `Dear Valued Customer,

We detected unauthorized sign-in attempts on your primary account from an unknown IP address in Moscow, Russia. 

To safeguard your assets and avoid permanent termination, you MUST verify your credentials immediately by clicking the secure verification portal below:

http://login-security-resolve-auth.xyz/verify?token=928471928

Failure to verify within 24 hours will result in immediate suspension and forfeiture of stored balances.

Do NOT ignore this official warning!
Customer Security Resolution Team`,
    expectedLabel: 'SPAM',
    reason: 'Urgent artificial deadline, threat of suspension, SPF/DMARC failure, Reply-To mismatch, and phishing portal link.',
  },
  {
    id: 'sample-2',
    title: 'Inheritance & Wire Transfer Claim',
    category: 'Scam',
    sender: 'barrister.musa.williams@lawyer-chambers-intl.net',
    subject: 'CONFIDENTIAL: Mutual Business Proposition ($14,500,000 USD)',
    rawHeaders: `From: "Barrister Musa Williams" <barrister.musa.williams@lawyer-chambers-intl.net>
Reply-To: private.claims.desk@gmail.com
Return-Path: <bounce@outbound-relay.top>
Authentication-Results: mx.mailguard.local; spf=softfail; dkim=none; dmarc=fail
Received: from relay-12.outbound-relay.top (45.142.193.22) by mx.mailguard.local with ESMTP
Message-ID: <claim-1450@outbound-relay.top>`,
    body: `Dearest Beloved Friend,

I am Barrister Musa Williams, senior legal counsel to late engineer Dr. Arthur Reynolds who tragically passed away leaving an unclaimed estate portfolio valued at $14,500,000 USD in a private treasury vault.

After thorough search, your surname matched our records. I propose presenting you as the legitimate next of kin so the funds can be released immediately into your offshore account. We will share the proceeds 60% for you and 40% for my legal team.

Kindly send:
1. Full Legal Name
2. Private Direct Phone Number
3. Valid Passport Copy or ID
4. Bank Wire Routing Information

Act discreetly. 100% risk free transaction.

Respectfully yours,
Barrister Musa Williams`,
    expectedLabel: 'SPAM',
    reason: 'Advance-fee fraud pattern, massive monetary claim, free webmail Reply-To redirection, and request for bank routing numbers.',
  },
  {
    id: 'sample-3',
    title: 'Unclaimed Lottery Prize & Gift Card',
    category: 'Lottery & Prize',
    sender: 'winner-claims@global-rewards-promotions.org',
    subject: 'CONGRATULATIONS! You Won $5,000 Apple Gift Card + Cash Reward!',
    rawHeaders: `From: "Global Telecom Awards" <winner-claims@global-rewards-promotions.org>
Reply-To: payout-desk@claim-center-rewards.click
Return-Path: <mailer@claim-center-rewards.click>
Authentication-Results: mx.mailguard.local; spf=fail; dkim=fail; dmarc=fail
Received: from host77.claim-center-rewards.click (91.219.237.14) by mx.mailguard.local with ESMTP
Message-ID: <promo-992817@claim-center-rewards.click>`,
    body: `CONGRATULATIONS WINNER!!

Your email ID has been selected as the 1st prize winner of our annual Global Telecom Customer Appreciation sweepstakes!

Prize Package:
- $5,000 Apple Store Gift Card
- $25,000 Tax-Free Direct Wire Transfer

CLAIM CODE: WIN-992-817
CLAIM DEADLINE: TODAY ONLY (MIDNIGHT EST)

Click the link below and pay the nominal $19.99 customs clearing fee to release your guaranteed payout:
http://promo-claim-winner-today.com/claim-reward

Act NOW before your prize is given to an alternate runner-up!`,
    expectedLabel: 'SPAM',
    reason: 'Unsolicited sweepstakes lottery prize, advance customs clearing fee demand, high uppercase ratio, and failed SPF/DKIM/DMARC.',
  },
  {
    id: 'sample-4',
    title: 'Weekly Sprint Planning & Review Notes',
    category: 'Work / Team',
    sender: 'sarah.chen@acme-engineering.com',
    subject: 'Sprint 42 Planning Notes & Action Items (Oct 14)',
    rawHeaders: `From: "Sarah Chen" <sarah.chen@acme-engineering.com>
Reply-To: sarah.chen@acme-engineering.com
Return-Path: <sarah.chen@acme-engineering.com>
Authentication-Results: mx.acme-engineering.com; spf=pass; dkim=pass; dmarc=pass
Received: from mail-ed1-f48.acme-engineering.com (209.85.208.48) by mx.acme-engineering.com with ESMTPS
Message-ID: <sprint-42-notes@acme-engineering.com>`,
    body: `Hi team,

Thanks for joining today's sprint planning session. Here is a summary of the commitments and key dates for the next two weeks:

1. Frontend Team: Finish migrating the search table component to virtualized rows (Ticket ENG-482).
2. Backend Team: Complete the database indexing migration and monitor p99 latency in staging.
3. Design: Finalize the revised dashboard design specs in Figma by Wednesday.

Please make sure all tickets in Jira are updated before our daily standup tomorrow at 9:30 AM PT.

Let me know if there are any blockers or dependencies we missed.

Best regards,
Sarah Chen
Engineering Lead | Acme Platform`,
    expectedLabel: 'NOT_SPAM',
    reason: 'Clear workplace conversational context, authentic internal tone, and aligned passing SPF/DKIM/DMARC headers.',
  },
  {
    id: 'sample-5',
    title: 'GitHub Pull Request Review Request',
    category: 'Transactional',
    sender: 'notifications@github.com',
    subject: '[GitHub] Pull request #142 opened by alex-dev in core-service',
    rawHeaders: `From: "GitHub" <notifications@github.com>
Reply-To: reply@reply.github.com
Return-Path: <noreply@github.com>
Authentication-Results: mx.mailguard.local; spf=pass; dkim=pass; dmarc=pass
Received: from out-23.smtp.github.com (192.30.252.206) by mx.mailguard.local with ESMTPS
Message-ID: <acme-corp/core-service/pull/142@github.com>`,
    body: `Hey there,

alex-dev requested your review on pull request #142 in acme-corp/core-service:
"refactor(auth): simplify session token validation middleware"

Branch: feature/token-cleanup -> main
Changes: +42 lines, -89 lines across 4 files

Summary:
- Replaced custom JWT parse helper with standard library validator
- Added unit tests for expired session edge cases
- Verified backwards compatibility with legacy API keys

View pull request on GitHub:
https://github.com/acme-corp/core-service/pull/142

You are receiving this because you are a code owner for the auth module.`,
    expectedLabel: 'NOT_SPAM',
    reason: 'Standard transactional developer notification with authentic structure and passing SPF/DKIM/DMARC.',
  },
  {
    id: 'sample-6',
    title: 'Package Delivery Status Update',
    category: 'E-commerce',
    sender: 'shipping-updates@logistics-tracking.com',
    subject: 'Your order #892-4102 has shipped via Express Courier',
    rawHeaders: `From: "Express Courier Tracking" <shipping-updates@logistics-tracking.com>
Return-Path: <bounces@logistics-tracking.com>
Authentication-Results: mx.mailguard.local; spf=pass; dkim=pass; dmarc=pass
Received: from smtp02.logistics-tracking.com (198.51.100.24) by mx.mailguard.local with ESMTPS
Message-ID: <ord-892-4102@logistics-tracking.com>`,
    body: `Hello David,

Great news! Your recent order #892-4102 has shipped from our regional fulfillment center in Reno, NV.

Carrier: Express Priority Mail
Tracking Number: 9400 1118 9956 4291 0021 84
Estimated Delivery: Thursday, October 16 by 7:00 PM

Package contents:
- Ergonomic Mechanical Keyboard (Space Gray) x 1
- USB-C Braided Cable 2m x 2

You can track real-time delivery progress through the courier portal or download delivery receipts in your account portal.

Thank you for choosing our store!`,
    expectedLabel: 'NOT_SPAM',
    reason: 'Standard transactional e-commerce shipping notification with coherent item list and verified headers.',
  },
  {
    id: 'sample-7',
    title: 'LinkedIn Connection & Activity Digest',
    category: 'Social',
    sender: 'messages-noreply@linkedin.com',
    subject: 'Maya Patel invited you to connect and commented on your post',
    rawHeaders: `From: "LinkedIn" <messages-noreply@linkedin.com>
Return-Path: <m-10294@bounce.linkedin.com>
Authentication-Results: mx.mailguard.local; spf=pass; dkim=pass; dmarc=pass
Received: from maila-bd.linkedin.com (108.174.3.151) by mx.mailguard.local with ESMTPS
Message-ID: <digest-4491@mail.linkedin.com>`,
    body: `Hi there,

Maya Patel (Staff Security Engineer) sent you a connection request on LinkedIn and commented on your post about email authentication standards.

Recent activity:
- 3 new profile views this week
- 2 community replies in AppSec Practitioners

View your direct message or accept the invitation in your network tab:
https://www.linkedin.com/mynetwork/

You are receiving social notification emails for your LinkedIn account.`,
    expectedLabel: 'NOT_SPAM',
    reason: 'Authentic social network notification digest with verified LinkedIn authentication headers.',
  },
  {
    id: 'sample-8',
    title: 'Seasonal Flash Sale & Promo Code',
    category: 'Promotional',
    sender: 'offers@gear-supply-newsletter.com',
    subject: '48-Hour Flash Sale: 25% off workspace accessories + coupon code',
    rawHeaders: `From: "Gear Supply" <offers@gear-supply-newsletter.com>
Return-Path: <bounce@gear-supply-newsletter.com>
Authentication-Results: mx.mailguard.local; spf=pass; dkim=pass; dmarc=pass
Received: from mta1.gear-supply-newsletter.com (203.0.113.78) by mx.mailguard.local with ESMTPS
Message-ID: <autumn-sale-25@gear-supply-newsletter.com>`,
    body: `Hello Subscriber,

Our autumn workspace collection is now on sale! Enjoy a 25% discount on standing desk mats, USB hubs, and monitor lights with promo code AUTUMN25 at checkout.

Shop the seasonal collection:
https://gear-supply-newsletter.com/seasonal-offer

Offer valid through Sunday night. If you prefer fewer promotional updates, you can unsubscribe anytime using the link in your preferences.`,
    expectedLabel: 'NOT_SPAM',
    reason: 'Standard opted-in promotional newsletter with clear discount terms, unsubscribe option, and valid SPF/DKIM.',
  },
  {
    id: 'sample-9',
    title: 'Fake Bank & Payment Wire Hold Alert',
    category: 'Fake Bank & Payment',
    sender: 'alerts@chase-verify-billing.xyz',
    subject: 'URGENT: Chase Wire Transfer Hold & Card Suspended ($2,480.00)',
    rawHeaders: `From: "Chase Fraud Protection" <alerts@chase-verify-billing.xyz>
Reply-To: resolution-desk@payments-secure-check.top
Return-Path: <mailer@payments-secure-check.top>
Authentication-Results: mx.mailguard.local; spf=fail; dkim=fail; dmarc=fail
Received: from srv-91.payments-secure-check.top (194.26.135.88) by mx.mailguard.local with ESMTP
Message-ID: <8821901@payments-secure-check.top>`,
    body: `Chase Fraud Monitoring Notice:

An unauthorized transaction of $2,480.00 via Zelle / Wire Transfer is currently pending on your Chase checking account. For your protection, your debit card has been temporarily frozen (Card Suspended).

To cancel this unauthorized charge and lift the payment on hold, you must complete KYC verification and update payment method within 12 hours:

http://chase-verify-billing.xyz/confirm-wire-transfer

Failure to verify your card details will result in permanent account lock.`,
    expectedLabel: 'SPAM',
    reason: 'Spoofs Chase Bank display name from an unverified .xyz domain, fails SPF/DKIM/DMARC, and pressures user to verify card details.',
  },
  {
    id: 'sample-10',
    title: 'OTP / 2FA Verification Code Scam',
    category: 'OTP Scam',
    sender: 'security-otp@account-alerts-verify.click',
    subject: 'ACTION REQUIRED: Reply With Your 6-Digit OTP Code to Cancel Transfer',
    rawHeaders: `From: "PayPal Security Desk" <security-otp@account-alerts-verify.click>
Reply-To: otp-verification@fast-helpdesk.xyz
Return-Path: <bounce@account-alerts-verify.click>
Authentication-Results: mx.mailguard.local; spf=fail; dkim=none; dmarc=fail
Received: from node4.account-alerts-verify.click (185.156.73.54) by mx.mailguard.local with ESMTP
Message-ID: <otp-51920@fast-helpdesk.xyz>`,
    body: `URGENT SECURITY ALERT:

Someone tried to log in to your PayPal wallet and initiate a $1,850 transfer. A 6-digit verification code (OTP) has just been sent to your registered mobile number.

To stop this login and cancel this transfer immediately, please REPLY WITH the 6-digit code you received or enter your OTP at our security desk within 10 minutes:

http://account-alerts-verify.click/verify-otp

Your one-time passcode expires in 10 minutes. Reply with your security code now to avoid account lock!`,
    expectedLabel: 'SPAM',
    reason: 'Classic OTP social-engineering scam asking the recipient to reply with or enter a 6-digit verification code to cancel a fake transfer.',
  },
  {
    id: 'sample-11',
    title: 'Fake Remote Data Entry Job & Equipment Scam',
    category: 'Job Scam',
    sender: 'amazon.hr.talentdesk@gmail.com',
    subject: 'Immediate Hire: Remote Data Entry Clerk ($450/day - No Interview)',
    rawHeaders: `From: "Amazon HR Department" <amazon.hr.talentdesk@gmail.com>
Reply-To: hr.onboarding.team99@outlook.com
Return-Path: <amazon.hr.talentdesk@gmail.com>
Authentication-Results: mx.mailguard.local; spf=pass; dkim=pass; dmarc=fail
Received: from mail-sor-f65.google.com (209.85.220.65) by mx.mailguard.local with ESMTPS
Message-ID: <hr-offer-9921@gmail.com>`,
    body: `Congratulations Candidate,

Our Talent Acquisition team reviewed your profile and selected you for an immediate hire Work From Home Remote Data Entry Clerk role!

Compensation: Earn $450/day ($2,250 weekly pay) — No experience required and no interview needed!

To claim your starter kit and receive your training check for home-office equipment reimbursement, please contact our HR Coordinator immediately on Telegram (@hr_onboarding_desk) or WhatsApp, and reply with:
1. Full Legal Name & SSN
2. Bank Routing Information for direct deposit form
3. $150 refundable equipment fee once your mobile deposit clears

Act now — spots close today!`,
    expectedLabel: 'SPAM',
    reason: 'Free @gmail.com sender spoofing Amazon HR, unrealistic $450/day no-interview remote pay, Telegram redirect, and upfront equipment/SSN request.',
  },
  {
    id: 'sample-12',
    title: 'CEO Impersonation & Malicious Invoice Attachment',
    category: 'Impersonation & Malware',
    sender: 'david.miller.ceo@gmail.com',
    subject: 'URGENT: Confidential Wire & Attached Remittance (invoice_2026.pdf.exe)',
    rawHeaders: `From: "David Miller (CEO)" <david.miller.ceo@gmail.com>
Reply-To: finance-urgent@wire-settlement.xyz
Return-Path: <bounce@wire-settlement.xyz>
Authentication-Results: mx.mailguard.local; spf=fail; dkim=none; dmarc=fail
Content-Disposition: attachment; filename="invoice_2026.pdf.exe"`,
    body: `Are you at your desk? I am in a meeting right now — do not call.

Please process an urgent wire transfer of $18,450 for a confidential vendor invoice today. Open the attached file invoice_2026.pdf.exe (or remittance_macro.xlsm) and review the payment instructions on our secure portal:

https://secure-login.paypa1.com/account/update-payment
http://login-security-resolve-auth.xyz/verify?token=77381

Act discreetly and confirm once initiated.`,
    expectedLabel: 'SPAM',
    reason: 'Executive CEO impersonation from free @gmail.com with Reply-To spoofing, double-extension executable attachment (invoice_2026.pdf.exe), and typosquatted/malicious URLs.',
  },
];
