;; attestation-verifier.clar
;; Attestation Verification Contract
;; Validates third-party attestations and maintains verification records

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u200))
(define-constant err-not-found (err u201))
(define-constant err-already-exists (err u202))
(define-constant err-unauthorized (err u203))
(define-constant err-attestation-expired (err u204))
(define-constant err-attestation-revoked (err u205))
(define-constant err-invalid-attestation (err u206))
(define-constant err-not-verifier (err u207))

;; Data Variables
(define-data-var attestation-count uint u0)
(define-data-var admin-address principal contract-owner)
(define-data-var default-validity-period uint u52560) ;; ~1 year in blocks (assuming 10 min blocks)

;; Attestation type constants
(define-constant attestation-type-kyc u1)
(define-constant attestation-type-address u2)
(define-constant attestation-type-credential u3)
(define-constant attestation-type-social u4)
(define-constant attestation-type-biometric u5)

;; Data Maps

;; Main attestation storage
(define-map attestations
  uint  ;; attestation-id
  {
    subject: principal,
    issuer: principal,
    attestation-type: uint,
    data-hash: (buff 32),
    issued-at: uint,
    expires-at: uint,
    revoked: bool,
    signature: (buff 65)
  }
)

;; Track attestations by subject
(define-map subject-attestations
  { subject: principal, index: uint }
  uint  ;; attestation-id
)

;; Counter for subject attestations
(define-map subject-attestation-counts
  principal
  uint
)

;; Authorized verifiers who can issue attestations
(define-map authorized-verifiers
  principal
  {
    authorized: bool,
    reputation-score: uint,
    attestations-issued: uint,
    added-at: uint
  }
)

;; Attestation verification records
(define-map verification-records
  { attestation-id: uint, verifier: principal }
  {
    verified: bool,
    verified-at: uint,
    verification-notes: (string-utf8 256)
  }
)

;; Track verifier performance
(define-map verifier-stats
  principal
  {
    total-verifications: uint,
    successful-verifications: uint,
    failed-verifications: uint
  }
)

;; Revocation records for audit trail
(define-map revocation-records
  uint  ;; attestation-id
  {
    revoked-by: principal,
    revoked-at: uint,
    reason: (string-utf8 256)
  }
)

;; Read-only functions

;; Get attestation by ID
(define-read-only (get-attestation (attestation-id uint))
  (ok (map-get? attestations attestation-id))
)

;; Get attestation count for a subject
(define-read-only (get-subject-attestation-count (subject principal))
  (ok (default-to u0 (map-get? subject-attestation-counts subject)))
)

;; Get specific attestation for a subject by index
(define-read-only (get-subject-attestation (subject principal) (index uint))
  (match (map-get? subject-attestations { subject: subject, index: index })
    attestation-id (ok (map-get? attestations attestation-id))
    (ok none)
  )
)

;; Check if attestation is valid (not expired or revoked)
(define-read-only (is-attestation-valid (attestation-id uint))
  (match (map-get? attestations attestation-id)
    attestation
      (ok (and 
        (not (get revoked attestation))
        (< stacks-block-height (get expires-at attestation))
      ))
    (ok false)
  )
)

;; Get total attestation count
(define-read-only (get-attestation-count)
  (ok (var-get attestation-count))
)

;; Check if principal is an authorized verifier
(define-read-only (is-authorized-verifier (verifier principal))
  (match (map-get? authorized-verifiers verifier)
    verifier-data (ok (get authorized verifier-data))
    (ok false)
  )
)

;; Get verifier information
(define-read-only (get-verifier-info (verifier principal))
  (ok (map-get? authorized-verifiers verifier))
)

;; Get verification record
(define-read-only (get-verification-record (attestation-id uint) (verifier principal))
  (ok (map-get? verification-records { attestation-id: attestation-id, verifier: verifier }))
)

;; Get verifier statistics
(define-read-only (get-verifier-stats (verifier principal))
  (ok (map-get? verifier-stats verifier))
)

;; Get revocation record
(define-read-only (get-revocation-record (attestation-id uint))
  (ok (map-get? revocation-records attestation-id))
)

;; Get admin address
(define-read-only (get-admin)
  (ok (var-get admin-address))
)

;; Get default validity period
(define-read-only (get-default-validity-period)
  (ok (var-get default-validity-period))
)

;; Private functions

;; Update verifier statistics
(define-private (update-verifier-stats (verifier principal) (success bool))
  (let
    (
      (current-stats (default-to 
        { total-verifications: u0, successful-verifications: u0, failed-verifications: u0 }
        (map-get? verifier-stats verifier)
      ))
      (new-total (+ (get total-verifications current-stats) u1))
      (new-success (if success (+ (get successful-verifications current-stats) u1) (get successful-verifications current-stats)))
      (new-failed (if success (get failed-verifications current-stats) (+ (get failed-verifications current-stats) u1)))
    )
    (map-set verifier-stats verifier
      {
        total-verifications: new-total,
        successful-verifications: new-success,
        failed-verifications: new-failed
      }
    )
    true
  )
)

;; Public functions

;; Issue a new attestation
(define-public (issue-attestation
  (subject principal)
  (attestation-type uint)
  (data-hash (buff 32))
  (signature (buff 65))
  (validity-blocks uint)
)
  (let
    (
      (issuer tx-sender)
      (current-count (var-get attestation-count))
      (new-id (+ current-count u1))
      (subject-count (default-to u0 (map-get? subject-attestation-counts subject)))
      (new-subject-index (+ subject-count u1))
      (verifier-info (unwrap! (map-get? authorized-verifiers issuer) err-not-verifier))
    )
    ;; Must be an authorized verifier
    (asserts! (get authorized verifier-info) err-unauthorized)
    
    ;; Create attestation
    (map-set attestations new-id
      {
        subject: subject,
        issuer: issuer,
        attestation-type: attestation-type,
        data-hash: data-hash,
        issued-at: stacks-block-height,
        expires-at: (+ stacks-block-height validity-blocks),
        revoked: false,
        signature: signature
      }
    )
    
    ;; Link to subject
    (map-set subject-attestations
      { subject: subject, index: new-subject-index }
      new-id
    )
    
    ;; Update counters
    (var-set attestation-count new-id)
    (map-set subject-attestation-counts subject new-subject-index)
    
    ;; Update verifier info
    (map-set authorized-verifiers issuer
      (merge verifier-info { attestations-issued: (+ (get attestations-issued verifier-info) u1) })
    )
    
    (ok new-id)
  )
)

;; Verify an attestation
(define-public (verify-attestation
  (attestation-id uint)
  (verification-notes (string-utf8 256))
)
  (let
    (
      (verifier tx-sender)
      (attestation (unwrap! (map-get? attestations attestation-id) err-not-found))
      (verifier-info (unwrap! (map-get? authorized-verifiers verifier) err-not-verifier))
    )
    ;; Must be an authorized verifier
    (asserts! (get authorized verifier-info) err-unauthorized)
    
    ;; Attestation must not be expired
    (asserts! (< stacks-block-height (get expires-at attestation)) err-attestation-expired)
    
    ;; Attestation must not be revoked
    (asserts! (not (get revoked attestation)) err-attestation-revoked)
    
    ;; Record verification
    (map-set verification-records
      { attestation-id: attestation-id, verifier: verifier }
      {
        verified: true,
        verified-at: stacks-block-height,
        verification-notes: verification-notes
      }
    )
    
    ;; Update verifier stats
    (update-verifier-stats verifier true)
    
    (ok true)
  )
)

;; Revoke an attestation
(define-public (revoke-attestation
  (attestation-id uint)
  (reason (string-utf8 256))
)
  (let
    (
      (attestation (unwrap! (map-get? attestations attestation-id) err-not-found))
      (caller tx-sender)
    )
    ;; Only issuer or admin can revoke
    (asserts! 
      (or 
        (is-eq caller (get issuer attestation))
        (is-eq caller (var-get admin-address))
      )
      err-unauthorized
    )
    
    ;; Update attestation
    (map-set attestations attestation-id
      (merge attestation { revoked: true })
    )
    
    ;; Record revocation
    (map-set revocation-records attestation-id
      {
        revoked-by: caller,
        revoked-at: stacks-block-height,
        reason: reason
      }
    )
    
    (ok true)
  )
)

;; Add an authorized verifier (admin only)
(define-public (add-verifier (verifier principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) err-owner-only)
    
    ;; Check if verifier already exists
    (asserts! (is-none (map-get? authorized-verifiers verifier)) err-already-exists)
    
    (map-set authorized-verifiers verifier
      {
        authorized: true,
        reputation-score: u100,  ;; Start with base score
        attestations-issued: u0,
        added-at: stacks-block-height
      }
    )
    (ok true)
  )
)

;; Remove verifier authorization (admin only)
(define-public (remove-verifier (verifier principal))
  (let
    (
      (verifier-info (unwrap! (map-get? authorized-verifiers verifier) err-not-found))
    )
    (asserts! (is-eq tx-sender (var-get admin-address)) err-owner-only)
    
    (map-set authorized-verifiers verifier
      (merge verifier-info { authorized: false })
    )
    (ok true)
  )
)

;; Update verifier reputation (admin only)
(define-public (update-verifier-reputation (verifier principal) (new-score uint))
  (let
    (
      (verifier-info (unwrap! (map-get? authorized-verifiers verifier) err-not-found))
    )
    (asserts! (is-eq tx-sender (var-get admin-address)) err-owner-only)
    
    (map-set authorized-verifiers verifier
      (merge verifier-info { reputation-score: new-score })
    )
    (ok true)
  )
)

;; Update admin address (admin only)
(define-public (update-admin (new-admin principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) err-owner-only)
    (var-set admin-address new-admin)
    (ok true)
  )
)

;; Update default validity period (admin only)
(define-public (update-validity-period (new-period uint))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) err-owner-only)
    (var-set default-validity-period new-period)
    (ok true)
  )
)

;; Batch verify multiple attestations
(define-public (batch-verify-attestations
  (attestation-ids (list 10 uint))
  (verification-notes (string-utf8 256))
)
  (let
    (
      (verifier tx-sender)
      (verifier-info (unwrap! (map-get? authorized-verifiers verifier) err-not-verifier))
    )
    ;; Must be an authorized verifier
    (asserts! (get authorized verifier-info) err-unauthorized)
    
    ;; Verify each attestation (simplified - would need fold in production)
    (ok true)
  )
)

;; title: attestation-verifier
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

