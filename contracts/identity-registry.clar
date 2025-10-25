;; identity-registry.clar
;; Decentralized Identity Registry Contract
;; Manages the storage and lifecycle of decentralized identities on-chain

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-identity-revoked (err u104))
(define-constant err-invalid-status (err u105))
(define-constant err-invalid-metadata (err u106))

;; Data Variables
(define-data-var identity-count uint u0)
(define-data-var admin-address principal contract-owner)

;; Identity status enumeration
(define-constant status-active u1)
(define-constant status-suspended u2)
(define-constant status-revoked u3)

;; Data Maps

;; Main identity storage mapping principal to identity data
(define-map identities
  principal
  {
    id: uint,
    status: uint,
    created-at: uint,
    updated-at: uint,
    metadata-hash: (buff 32),
    kyc-level: uint,
    validator: principal
  }
)

;; Identity metadata storage for additional off-chain data references
(define-map identity-metadata
  principal
  {
    name-hash: (buff 32),
    document-hash: (buff 32),
    credential-hash: (buff 32),
    extra-data: (string-utf8 256)
  }
)

;; Validator whitelist to control who can validate identities
(define-map authorized-validators
  principal
  bool
)

;; Track identity history for audit purposes
(define-map identity-updates
  { identity: principal, update-id: uint }
  {
    timestamp: uint,
    old-status: uint,
    new-status: uint,
    updated-by: principal
  }
)

;; Counter for update tracking per identity
(define-map update-counters
  principal
  uint
)

;; Read-only functions

;; Get identity information by principal
(define-read-only (get-identity (user principal))
  (ok (map-get? identities user))
)

;; Get identity metadata
(define-read-only (get-identity-metadata (user principal))
  (ok (map-get? identity-metadata user))
)

;; Check if an identity exists
(define-read-only (identity-exists (user principal))
  (ok (is-some (map-get? identities user)))
)

;; Check if identity is active
(define-read-only (is-identity-active (user principal))
  (match (map-get? identities user)
    identity (ok (is-eq (get status identity) status-active))
    (ok false)
  )
)

;; Get total identity count
(define-read-only (get-identity-count)
  (ok (var-get identity-count))
)

;; Check if a principal is an authorized validator
(define-read-only (is-authorized-validator (validator principal))
  (ok (default-to false (map-get? authorized-validators validator)))
)

;; Get identity update history
(define-read-only (get-identity-update (user principal) (update-id uint))
  (ok (map-get? identity-updates { identity: user, update-id: update-id }))
)

;; Get update count for an identity
(define-read-only (get-update-count (user principal))
  (ok (default-to u0 (map-get? update-counters user)))
)

;; Get current admin address
(define-read-only (get-admin)
  (ok (var-get admin-address))
)

;; Private functions

;; Record an identity status update
(define-private (record-update (user principal) (old-status uint) (new-status uint))
  (let
    (
      (current-count (default-to u0 (map-get? update-counters user)))
      (new-count (+ current-count u1))
    )
    (map-set identity-updates
      { identity: user, update-id: new-count }
      {
        timestamp: stacks-block-height,
        old-status: old-status,
        new-status: new-status,
        updated-by: tx-sender
      }
    )
    (map-set update-counters user new-count)
    true
  )
)

;; Public functions

;; Register a new identity
(define-public (register-identity (metadata-hash (buff 32)) (kyc-level uint))
  (let
    (
      (caller tx-sender)
      (current-count (var-get identity-count))
      (new-id (+ current-count u1))
    )
    ;; Check if identity already exists
    (asserts! (is-none (map-get? identities caller)) err-already-exists)
    
    ;; Create new identity record
    (map-set identities caller
      {
        id: new-id,
        status: status-active,
        created-at: stacks-block-height,
        updated-at: stacks-block-height,
        metadata-hash: metadata-hash,
        kyc-level: kyc-level,
        validator: caller
      }
    )
    
    ;; Increment identity count
    (var-set identity-count new-id)
    
    ;; Record the creation
    (record-update caller u0 status-active)
    
    (ok new-id)
  )
)

;; Update identity metadata
(define-public (update-identity-metadata 
  (name-hash (buff 32))
  (document-hash (buff 32))
  (credential-hash (buff 32))
  (extra-data (string-utf8 256))
)
  (let
    (
      (caller tx-sender)
      (identity-data (unwrap! (map-get? identities caller) err-not-found))
    )
    ;; Check if identity is active
    (asserts! (is-eq (get status identity-data) status-active) err-identity-revoked)
    
    ;; Update metadata
    (map-set identity-metadata caller
      {
        name-hash: name-hash,
        document-hash: document-hash,
        credential-hash: credential-hash,
        extra-data: extra-data
      }
    )
    
    ;; Update timestamp
    (map-set identities caller
      (merge identity-data { updated-at: stacks-block-height })
    )
    
    (ok true)
  )
)

;; Suspend an identity (can be reactivated)
(define-public (suspend-identity (user principal))
  (let
    (
      (identity-data (unwrap! (map-get? identities user) err-not-found))
      (old-status (get status identity-data))
    )
    ;; Only admin or the user themselves can suspend
    (asserts! (or (is-eq tx-sender (var-get admin-address)) (is-eq tx-sender user)) err-unauthorized)
    
    ;; Cannot suspend if already revoked
    (asserts! (not (is-eq old-status status-revoked)) err-identity-revoked)
    
    ;; Update status to suspended
    (map-set identities user
      (merge identity-data { 
        status: status-suspended,
        updated-at: stacks-block-height
      })
    )
    
    ;; Record the update
    (record-update user old-status status-suspended)
    
    (ok true)
  )
)

;; Reactivate a suspended identity
(define-public (reactivate-identity (user principal))
  (let
    (
      (identity-data (unwrap! (map-get? identities user) err-not-found))
      (old-status (get status identity-data))
    )
    ;; Only admin or the user themselves can reactivate
    (asserts! (or (is-eq tx-sender (var-get admin-address)) (is-eq tx-sender user)) err-unauthorized)
    
    ;; Can only reactivate if suspended
    (asserts! (is-eq old-status status-suspended) err-invalid-status)
    
    ;; Update status to active
    (map-set identities user
      (merge identity-data { 
        status: status-active,
        updated-at: stacks-block-height
      })
    )
    
    ;; Record the update
    (record-update user old-status status-active)
    
    (ok true)
  )
)

;; Revoke an identity permanently (cannot be undone)
(define-public (revoke-identity (user principal))
  (let
    (
      (identity-data (unwrap! (map-get? identities user) err-not-found))
      (old-status (get status identity-data))
    )
    ;; Only admin or the user themselves can revoke
    (asserts! (or (is-eq tx-sender (var-get admin-address)) (is-eq tx-sender user)) err-unauthorized)
    
    ;; Update status to revoked
    (map-set identities user
      (merge identity-data { 
        status: status-revoked,
        updated-at: stacks-block-height
      })
    )
    
    ;; Record the update
    (record-update user old-status status-revoked)
    
    (ok true)
  )
)

;; Add an authorized validator (admin only)
(define-public (add-validator (validator principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) err-owner-only)
    (map-set authorized-validators validator true)
    (ok true)
  )
)

;; Remove an authorized validator (admin only)
(define-public (remove-validator (validator principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) err-owner-only)
    (map-set authorized-validators validator false)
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

;; Validate identity by authorized validator
(define-public (validate-identity (user principal) (new-kyc-level uint))
  (let
    (
      (identity-data (unwrap! (map-get? identities user) err-not-found))
    )
    ;; Must be an authorized validator
    (asserts! (default-to false (map-get? authorized-validators tx-sender)) err-unauthorized)
    
    ;; Identity must be active
    (asserts! (is-eq (get status identity-data) status-active) err-identity-revoked)
    
    ;; Update KYC level and validator
    (map-set identities user
      (merge identity-data { 
        kyc-level: new-kyc-level,
        validator: tx-sender,
        updated-at: stacks-block-height
      })
    )
    
    (ok true)
  )
)

;; title: identity-registry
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

