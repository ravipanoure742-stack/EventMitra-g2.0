# EventMitra Firestore Security Specification (Phase 0)

## 1. Core Data Invariants
1. **PII Isolation**: User profiles (`/users/{userId}`) and vendor private documents/contact info (`/vendors/{vendorId}/private/details`) are readable and writable ONLY by the resource owner or a verified administrator.
2. **No Self-Assigned Privileges**: Users cannot assign `role == 'admin'`, approve their own vendor listings (`approvalStatus == 'approved'`), mark themselves `isVerified: true`, or mark a payment `status == 'successful'`.
3. **Referential Integrity**: Bookings, enquiries, reviews, and subscriptions must reference an existing vendor (and reviews must reference an existing completed booking owned by `request.auth.uid`).
4. **Payment Activation Guard**: Manual PhonePe UPI and gateway payment records created by users must start in `pending` or `under_verification` status. Paid subscriptions activate strictly through administrator verification.
5. **Terminal State Locking**: Bookings in `completed` or `cancelled` status cannot be modified by non-administrators; verified `successful` or `refunded` payments cannot be tampered with by non-administrators.
6. **Temporal Integrity**: `createdAt` on create and `updatedAt` on create/update must equal `request.time`.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Admin Self-Escalation**: Creating `/users/{uid}` with `role: "admin"` as a non-admin email.
2. **Email Spoofing**: Accessing admin operations with `email: "ravipanoure742@gmail.com"` when `email_verified: false`.
3. **Self-Approved Vendor**: Creating `/vendors/{id}` with `approvalStatus: "approved"` or `isVerified: true`.
4. **Ghost / Shadow Field Injection**: Updating `/vendors/{id}` with an undeclared field `isSuperFeatured: true`.
5. **Cross-User PII Read**: Authenticated customer reading `/users/{otherUid}` or `/vendors/{id}/private/details`.
6. **Self-Verified Manual UPI Payment**: Creating `/payments/{id}` with `status: "successful"` as a vendor.
7. **Paid Subscription Bypass**: Creating `/subscriptions/{id}` with `planSlug: "premium"` and `status: "active"` as a non-admin.
8. **Unverified / Fake Review**: Creating `/reviews/{id}` referencing a `bookingId` whose status is `new_request` instead of `completed`.
9. **Terminal Booking Tampering**: Modifying `quotedAmount` on a booking whose status is already `completed`.
10. **ID Poisoning**: Writing to `/vendors/{1500-char-id}` or an ID containing invalid characters.
11. **Oversized String / Array DoW**: Submitting a vendor `description` exceeding 2000 characters or `services` exceeding 25 items.
12. **Blanket List Scraping**: Listing `/bookings`, `/payments`, or `/users` without owning the queried documents as a non-admin.
