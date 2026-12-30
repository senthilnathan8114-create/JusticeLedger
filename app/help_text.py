"""The fixed knowledge base behind the floating assistant's "How do I use Justice Ledger?" mode. One fact per line so each
line can be cited. The assistant answers ONLY from these lines (grounded.answer) or says it does not know."""
HELP = """Justice Ledger is a secure eVault for legal records. Every document's SHA-256 hash is recorded on a blockchain.
To upload a document, open Legal Documents and click Upload, then choose a file and a title.
Each uploaded document is screened for suspected forgery, encrypted, signed and recorded in a new block.
To verify a document, open Verify Document and upload your copy; the system compares its SHA-256 hash with the hash stored on the blockchain.
A verified result means the file is identical to what was registered; a tampered result means the file or the record was changed.
Open a document and click Proof package to download a proof file that anyone can verify offline with verify_package.py.
Open a document and click Disclose extract to reveal only chosen lines to another party without showing the rest.
Open a document and click New version to upload a corrected or updated file; earlier versions stay on the ledger.
The Blockchain Ledger page lists every block and lets an administrator validate the whole chain.
The Evidence Vault stores evidence under a key; three wrong key attempts lock the item for 30 seconds.
Open an evidence item and click Chain of custody to see or record each hand-over of the evidence on the ledger.
Sharing lets a document owner grant consent to another organisation; consents can expire and can be revoked.
Smart Contracts shows the sharing rules stored on the blockchain, including consent expiry and approval limits.
Smart Search finds documents by meaning, so a search for property dispute also finds land and deed.
My Security lets you enable one-time-password login, QR login and passkeys for fingerprint or device PIN sign-in.
Administrators manage members and roles under Members.
Only administrators can open Network Nodes, Key Management and Integrations.
Network Nodes shows peer institutions and can audit the chain against them and heal it from the majority.
Key Management lets an administrator rotate the master encryption key and issue recovery shares.
Integrations lets an administrator create API keys and webhooks for an e-filing system.
Pilot Feedback is a ten-question usability survey.
The AI assistant answers questions about a document using only that document and cites its line numbers.
If the document does not contain the answer, the assistant says it was not found instead of guessing.
The assistant gives general information and is not legal advice.
Activity Log shows who did what, and it is protected by a hash chain so entries cannot be quietly edited.
"""
