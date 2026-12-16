# Phishing and Credential Theft Response

## Detection
User reports of suspicious email, links to lookalike domains such as paypa1 instead of paypal, or sign-ins from unusual locations right after a user clicked a link.

## Triage
1. Collect the original email with headers, the URL and the sender address.
2. Check the domain and URL reputation. Determine who else received the same message.
3. Find out whether the user entered credentials or opened an attachment.

## Containment
- Remove the message from all mailboxes and block the sender and domain.
- If credentials were entered: reset the password, revoke sessions and tokens, and review mailbox rules for forwarding.
- Require MFA for the affected user.

## Follow-up
Run awareness training for affected users and report the lookalike domain for takedown.
