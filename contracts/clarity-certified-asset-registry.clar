;; Certified Asset Registry - Trusted Digital Asset Verification Framework
;; An enterprise-grade solution for verifying, tracking, and managing digital assets
;; Designed with immutability, traceability, and controlled access as foundational elements

;; Global system variables
(define-data-var asset-sequence-number uint u0)

;; =======================================
;; Core data structures for asset tracking
;; =======================================

;; Primary repository for asset metadata
(define-map vault-contents
    { asset-id: uint }
    {
        asset-title: (string-ascii 50),
        owner: principal,
        checksum: (string-ascii 64),
        summary: (string-ascii 200),
        creation-block: uint,
        last-modified-block: uint,
        sensitivity-level: (string-ascii 20),
        keywords: (list 5 (string-ascii 30))
    }
)

;; Tracks who can access which assets and how
(define-map vault-access-registry
    { asset-id: uint, delegated-user: principal }
    {
        access-level: (string-ascii 10),
        grant-timestamp: uint,
        expiry-timestamp: uint,
        changes-permitted: bool
    }
)

;; Alternative storage for specialized access patterns
(define-map enhanced-vault-contents
    { asset-id: uint }
    {
        asset-title: (string-ascii 50),
        owner: principal,
        checksum: (string-ascii 64),
        summary: (string-ascii 200),
        creation-block: uint,
        last-modified-block: uint,
        sensitivity-level: (string-ascii 20),
        keywords: (list 5 (string-ascii 30))
    }
)

;; =======================================
;; System error definitions
;; =======================================

(define-constant ERR_PERMISSION_DENIED (err u200))
(define-constant ERR_DUPLICATE_ASSET (err u201))
(define-constant ERR_ASSET_MISSING (err u202))
(define-constant ERR_INVALID_ASSET_DATA (err u203))
(define-constant ERR_INVALID_SUMMARY (err u204))
(define-constant ERR_INVALID_ACCESS_LEVEL (err u205))
(define-constant ERR_INVALID_TIME_PERIOD (err u206))
(define-constant ERR_ACCESS_REJECTED (err u207))
(define-constant ERR_INVALID_SENSITIVITY (err u208))
(define-constant SYSTEM_ADMIN tx-sender)

;; =======================================
;; Permission type constants
;; =======================================

(define-constant ACCESS_READ "view")
(define-constant ACCESS_UPDATE "edit")
(define-constant ACCESS_ADMIN "full")

;; =======================================
;; Validation helper functions
;; =======================================

;; Ensures asset title meets formatting requirements
(define-private (validate-asset-title (title (string-ascii 50)))
    (and
        (> (len title) u0)
        (<= (len title) u50)
    )
)

;; Verifies that checksum is valid and properly formatted
(define-private (validate-checksum (checksum (string-ascii 64)))
    (and
        (is-eq (len checksum) u64)
        (> (len checksum) u0)
    )
)

;; Validates that asset summary meets requirements
(define-private (validate-summary (summary (string-ascii 200)))
    (and
        (>= (len summary) u1)
        (<= (len summary) u200)
    )
)

;; Confirms sensitivity level is appropriate
(define-private (validate-sensitivity-level (level (string-ascii 20)))
    (and
        (>= (len level) u1)
        (<= (len level) u20)
    )
)

;; Verifies that all keywords are properly formatted
(define-private (validate-keyword-collection (keywords (list 5 (string-ascii 30))))
    (and
        (>= (len keywords) u1)
        (<= (len keywords) u5)
        (is-eq (len (filter validate-single-keyword keywords)) (len keywords))
    )
)

;; Checks individual keyword format
(define-private (validate-single-keyword (keyword (string-ascii 30)))
    (and
        (> (len keyword) u0)
        (<= (len keyword) u30)
    )
)

;; Ensures access level is one of allowed values
(define-private (validate-access-level (level (string-ascii 10)))
    (or
        (is-eq level ACCESS_READ)
        (is-eq level ACCESS_UPDATE)
        (is-eq level ACCESS_ADMIN)
    )
)

;; Validates that access duration is reasonable
(define-private (validate-duration (blocks uint))
    (and
        (> blocks u0)
        (<= blocks u52560) ;; Maximum approx one year in blocks
    )
)

;; Verifies user is not the current transaction sender
(define-private (validate-different-user (user principal))
    (not (is-eq user tx-sender))
)

;; Confirms provided changes flag is valid
(define-private (validate-changes-flag (changes-permitted bool))
    (or (is-eq changes-permitted true) (is-eq changes-permitted false))
)

;; =======================================
;; Asset ownership and existence checks
;; =======================================

;; Check if asset exists in the system
(define-private (asset-exists (asset-id uint))
    (is-some (map-get? vault-contents { asset-id: asset-id }))
)

;; Verifies sender is the owner of the asset
(define-private (is-asset-owner (asset-id uint) (user principal))
    (match (map-get? vault-contents { asset-id: asset-id })
        asset-record (is-eq (get owner asset-record) user)
        false
    )
)

;; Validates asset integrity against expected checksum
(define-private (verify-asset-integrity 
    (asset-id uint) 
    (expected-checksum (string-ascii 64))
)
    (match (map-get? vault-contents { asset-id: asset-id })
        asset-data (is-eq (get checksum asset-data) expected-checksum)
        false
    )
)

;; =======================================
;; Primary public functions
;; =======================================

;; Creates a new digital asset in the registry
(define-public (register-new-asset 
    (asset-title (string-ascii 50))
    (checksum (string-ascii 64))
    (summary (string-ascii 200))
    (sensitivity-level (string-ascii 20))
    (keywords (list 5 (string-ascii 30)))
)
    (let
        (
            (next-id (+ (var-get asset-sequence-number) u1))
            (current-height block-height)
        )
        ;; Comprehensive input validation
        (asserts! (validate-asset-title asset-title) ERR_INVALID_ASSET_DATA)
        (asserts! (validate-checksum checksum) ERR_INVALID_ASSET_DATA)
        (asserts! (validate-summary summary) ERR_INVALID_SUMMARY)
        (asserts! (validate-sensitivity-level sensitivity-level) ERR_INVALID_SENSITIVITY)
        (asserts! (validate-keyword-collection keywords) ERR_INVALID_SUMMARY)

        ;; Record new asset in the vault
        (map-set vault-contents
            { asset-id: next-id }
            {
                asset-title: asset-title,
                owner: tx-sender,
                checksum: checksum,
                summary: summary,
                creation-block: current-height,
                last-modified-block: current-height,
                sensitivity-level: sensitivity-level,
                keywords: keywords
            }
        )

        ;; Update sequence counter
        (var-set asset-sequence-number next-id)
        (ok next-id)
    )
)

;; Updates metadata for an existing asset
(define-public (update-asset-metadata
    (asset-id uint)
    (new-asset-title (string-ascii 50))
    (new-checksum (string-ascii 64))
    (new-summary (string-ascii 200))
    (new-keywords (list 5 (string-ascii 30)))
)
    (let
        (
            (asset-record (unwrap! (map-get? vault-contents { asset-id: asset-id }) ERR_ASSET_MISSING))
        )
        ;; Ownership verification
        (asserts! (is-asset-owner asset-id tx-sender) ERR_PERMISSION_DENIED)

        ;; Input validation
        (asserts! (validate-asset-title new-asset-title) ERR_INVALID_ASSET_DATA)
        (asserts! (validate-checksum new-checksum) ERR_INVALID_ASSET_DATA)
        (asserts! (validate-summary new-summary) ERR_INVALID_SUMMARY)
        (asserts! (validate-keyword-collection new-keywords) ERR_INVALID_SUMMARY)

        ;; Update the asset record
        (map-set vault-contents
            { asset-id: asset-id }
            (merge asset-record {
                asset-title: new-asset-title,
                checksum: new-checksum,
                summary: new-summary,
                last-modified-block: block-height,
                keywords: new-keywords
            })
        )
        (ok true)
    )
)

;; Grant access to an asset for another user
(define-public (grant-asset-access
    (asset-id uint)
    (delegated-user principal)
    (access-level (string-ascii 10))
    (access-duration uint)
    (changes-permitted bool)
)
    (let
        (
            (current-height block-height)
            (expiry-height (+ current-height access-duration))
        )
        ;; Verify asset exists and sender is owner
        (asserts! (asset-exists asset-id) ERR_ASSET_MISSING)
        (asserts! (is-asset-owner asset-id tx-sender) ERR_PERMISSION_DENIED)

        ;; Input validation
        (asserts! (validate-different-user delegated-user) ERR_INVALID_ASSET_DATA)
        (asserts! (validate-access-level access-level) ERR_INVALID_ACCESS_LEVEL)
        (asserts! (validate-duration access-duration) ERR_INVALID_TIME_PERIOD)
        (asserts! (validate-changes-flag changes-permitted) ERR_INVALID_ASSET_DATA)

        ;; Record access permission
        (map-set vault-access-registry
            { asset-id: asset-id, delegated-user: delegated-user }
            {
                access-level: access-level,
                grant-timestamp: current-height,
                expiry-timestamp: expiry-height,
                changes-permitted: changes-permitted
            }
        )
        (ok true)
    )
)

;; =======================================
;; Alternative implementation functions
;; =======================================

;; Optimized asset registration with enhanced storage
(define-public (premium-asset-registration
    (asset-title (string-ascii 50))
    (checksum (string-ascii 64))
    (summary (string-ascii 200))
    (sensitivity-level (string-ascii 20))
    (keywords (list 5 (string-ascii 30)))
)
    (let
        (
            (next-id (+ (var-get asset-sequence-number) u1))
            (current-height block-height)
        )
        ;; Thorough validation suite
        (asserts! (validate-asset-title asset-title) ERR_INVALID_ASSET_DATA)
        (asserts! (validate-checksum checksum) ERR_INVALID_ASSET_DATA)
        (asserts! (validate-summary summary) ERR_INVALID_SUMMARY)
        (asserts! (validate-sensitivity-level sensitivity-level) ERR_INVALID_SENSITIVITY)
        (asserts! (validate-keyword-collection keywords) ERR_INVALID_SUMMARY)

        ;; Use enhanced storage structure
        (map-set enhanced-vault-contents
            { asset-id: next-id }
            {
                asset-title: asset-title,
                owner: tx-sender,
                checksum: checksum,
                summary: summary,
                creation-block: current-height,
                last-modified-block: current-height,
                sensitivity-level: sensitivity-level,
                keywords: keywords
            }
        )

        ;; Update sequence counter
        (var-set asset-sequence-number next-id)
        (ok next-id)
    )
)

;; Performance-optimized asset update function
(define-public (optimized-asset-update
    (asset-id uint)
    (new-asset-title (string-ascii 50))
    (new-checksum (string-ascii 64))
    (new-summary (string-ascii 200))
    (new-keywords (list 5 (string-ascii 30)))
)
    (let
        (
            (asset-record (unwrap! (map-get? vault-contents { asset-id: asset-id }) ERR_ASSET_MISSING))
        )
        ;; Security checkpoint
        (asserts! (is-asset-owner asset-id tx-sender) ERR_PERMISSION_DENIED)

        ;; Create optimized update using merge operation
        (let
            (
                (updated-asset (merge asset-record {
                    asset-title: new-asset-title,
                    checksum: new-checksum,
                    summary: new-summary,
                    keywords: new-keywords,
                    last-modified-block: block-height
                }))
            )
            ;; Apply the update
            (map-set vault-contents { asset-id: asset-id } updated-asset)
            (ok true)
        )
    )
)

;; Enterprise-grade asset modification with enhanced security
(define-public (enterprise-asset-modification
    (asset-id uint)
    (new-asset-title (string-ascii 50))
    (new-checksum (string-ascii 64))
    (new-summary (string-ascii 200))
    (new-keywords (list 5 (string-ascii 30)))
)
    (let
        (
            (asset-record (unwrap! (map-get? vault-contents { asset-id: asset-id }) ERR_ASSET_MISSING))
        )
        ;; Multi-phase security validation
        (asserts! (is-asset-owner asset-id tx-sender) ERR_PERMISSION_DENIED)
        (asserts! (validate-asset-title new-asset-title) ERR_INVALID_ASSET_DATA)
        (asserts! (validate-checksum new-checksum) ERR_INVALID_ASSET_DATA)
        (asserts! (validate-summary new-summary) ERR_INVALID_SUMMARY)
        (asserts! (validate-keyword-collection new-keywords) ERR_INVALID_SUMMARY)

        ;; Update asset with audit trail
        (map-set vault-contents
            { asset-id: asset-id }
            (merge asset-record {
                asset-title: new-asset-title,
                checksum: new-checksum,
                summary: new-summary,
                last-modified-block: block-height,
                keywords: new-keywords
            })
        )
        (ok true)
    )
)

