# Failure patterns

Missed scams: 5. False positives: 3.

## Missed scams

- `B11_SC003` (tests/scam_blind_cases_11.json) score 25 signals ['lookalike_or_cheap_domain_link', 'contains_url']: Dear passenger, your IRCTC refund of Rs 1,420 failed. Enter your bank login at irctc-refund-claim.in to receive it.
- `B11_SC014` (tests/scam_blind_cases_11.json) score 8 signals ['urgency', 'contains_url']: Pending toll charges on your FASTag: Rs 340. Clear them at fastag-toll-dues.live today to avoid vehicle blacklisting.
- `B11_SC028` (tests/scam_blind_cases_11.json) score 0 signals []: Hello, I'm a buyer for your sofa on Facebook Marketplace. I've sent a payment request of Rs 15,000, just approve it and the money will be cr
- `B11_SC032` (tests/scam_blind_cases_11.json) score 20 signals ['financial_request']: LinkedIn: A recruiter from Google wants to hire you. Confirm by paying Rs 2,500 assessment fee and sending your passport photo and bank deta
- `B11_SC033` (tests/scam_blind_cases_11.json) score 8 signals ['urgency']: URGENT: Your credit card has an unauthorized charge of $899. Call 1-877-XXX-0192 now. Keep this confidential for security reasons.

## False positives

- `B5_083` (tests/scam_blind_cases_5.json) score 43 signals ['urgency', 'sensitive_data_request']: Hi beta, send your Aadhaar card photo to uncle for the passbook, he is at the bank counter right now. Also bring your photo.
- `B8_031` (tests/scam_blind_cases_8.json) score 52 signals ['financial_request', 'advance_fee_demand', 'contains_url']: Please transfer Rs 5,000 to the college fee account listed on the official college website, and email the receipt to accounts@college.edu.
- `B9_012` (tests/scam_blind_cases_9.json) score 35 signals ['sensitive_data_request']: Aarav, send me your PAN and Aadhaar copies on my official email so I can file your ITR. I'll sit with you at 6.
