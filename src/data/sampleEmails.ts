import { SampleEmail } from '../types';

export const SAMPLE_EMAILS: SampleEmail[] = [
  {
    id: 'sample-1',
    title: 'Urgent Account Suspension Notice',
    category: 'Phishing',
    sender: 'security-alert@support-verify-auth99.com',
    subject: 'URGENT: Your Account Will Be Suspended Within 24 Hours',
    body: `Dear Valued Customer,

We detected unauthorized sign-in attempts on your primary account from an unknown IP address in Moscow, Russia. 

To safeguard your assets and avoid permanent termination, you MUST verify your credentials immediately by clicking the secure verification portal below:

http://login-security-resolve-auth.xyz/verify?token=928471928

Failure to verify within 24 hours will result in immediate suspension and forfeiture of stored balances.

Do NOT ignore this official warning!
Customer Security Resolution Team`,
    expectedLabel: 'SPAM',
    reason: 'Urgent artificial deadline, threat of suspension, suspicious mismatched domain, high punctuation.',
  },
  {
    id: 'sample-2',
    title: 'Inheritance & Wire Transfer Claim',
    category: 'Scam',
    sender: 'barrister.musa.williams@lawyer-chambers-intl.net',
    subject: 'CONFIDENTIAL: Mutual Business Proposition ($14,500,000 USD)',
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
    reason: 'Advance-fee fraud pattern, massive monetary claim, request for bank routing numbers and passports.',
  },
  {
    id: 'sample-3',
    title: 'Unclaimed Lottery Prize & Gift Card',
    category: 'Marketing',
    sender: 'winner-claims@global-rewards-promotions.org',
    subject: 'CONGRATULATIONS! You Won $5,000 Apple Gift Card + Cash Reward!',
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
    reason: 'Unsolicited sweepstakes prize, high uppercase percentage, demand for advance clearing fee.',
  },
  {
    id: 'sample-4',
    title: 'Weekly Sprint Planning & Review Notes',
    category: 'Work / Team',
    sender: 'sarah.chen@acme-engineering.com',
    subject: 'Sprint 42 Planning Notes & Action Items (Oct 14)',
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
    reason: 'Clear workplace conversational context, specific engineering terminology, authentic internal tone.',
  },
  {
    id: 'sample-5',
    title: 'GitHub Pull Request Review Request',
    category: 'Transactional',
    sender: 'notifications@github.com',
    subject: '[GitHub] Pull request #142 opened by alex-dev in core-service',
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
    reason: 'Standard transactional developer notification with authentic structure and clean repository links.',
  },
  {
    id: 'sample-6',
    title: 'Package Delivery Status Update',
    category: 'E-commerce',
    sender: 'shipping-updates@logistics-tracking.com',
    subject: 'Your order #892-4102 has shipped via Express Courier',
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
    reason: 'Standard transactional e-commerce shipping notification with coherent item list and tracking code.',
  },
  {
    id: 'sample-7',
    title: 'LinkedIn Connection & Activity Digest',
    category: 'Social',
    sender: 'messages-noreply@linkedin.com',
    subject: 'Maya Patel invited you to connect and commented on your post',
    body: `Hi there,

Maya Patel (Staff Security Engineer) sent you a connection request on LinkedIn and commented on your post about email authentication standards.

Recent activity:
- 3 new profile views this week
- 2 community replies in AppSec Practitioners

View your direct message or accept the invitation in your network tab:
https://www.linkedin.com/mynetwork/

You are receiving social notification emails for your LinkedIn account.`,
    expectedLabel: 'NOT_SPAM',
    reason: 'Authentic social network notification digest with standard activity alerts.',
  },
  {
    id: 'sample-8',
    title: 'Seasonal Flash Sale & Promo Code',
    category: 'Promotional',
    sender: 'offers@gear-supply-newsletter.com',
    subject: '48-Hour Flash Sale: 25% off workspace accessories + coupon code',
    body: `Hello Subscriber,

Our autumn workspace collection is now on sale! Enjoy a 25% discount on standing desk mats, USB hubs, and monitor lights with promo code AUTUMN25 at checkout.

Shop the seasonal collection:
https://gear-supply-newsletter.com/seasonal-offer

Offer valid through Sunday night. If you prefer fewer promotional updates, you can unsubscribe anytime using the link in your preferences.`,
    expectedLabel: 'NOT_SPAM',
    reason: 'Standard opted-in promotional newsletter with clear discount terms and unsubscribe notice.',
  },
];
