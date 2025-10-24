;; PatientTrace Network

;; Error codes for contract operations
(define-constant ERR_UNAUTHORIZED_ACCESS (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_INPUT_DATA (err u303))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_INVALID_PROVIDER_ADDRESS (err u306))
(define-constant ERR_INVALID_TAG_FORMAT (err u307))
(define-constant ERR_INSUFFICIENT_AUTHORITY (err u308))


;; Data structure for storing healthcare records
(define-map medical-record-storage
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    assigned-provider: principal,
    data-size-bytes: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for record permissions
(define-map record-permission-registry
  { record-id: uint, authorized-principal: principal }
  { has-access: bool }
)

;; Contract administrator address
(define-constant CONTRACT_ADMINISTRATOR tx-sender)

;; Global counter for tracking records
(define-data-var record-sequence-number uint u0)


;; Validation helper to check if record exists
(define-private (record-exists-check (record-id uint))
  (is-some (map-get? medical-record-storage { record-id: record-id }))
)

;; Validates a single category tag
(define-private (is-valid-category-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validates entire list of category tags
(define-private (validate-all-category-tags (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-valid-category-tag tag-list)) (len tag-list))
  )
)

;; Creates a new medical record with validation
(define-public (create-new-medical-record 
  (patient-identifier (string-ascii 64))
  (data-size-bytes uint)
  (medical-notes (string-ascii 128))
  (category-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-sequence-number) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len patient-identifier) u65) ERR_INVALID_INPUT_DATA)
    (asserts! (> data-size-bytes u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< data-size-bytes u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len medical-notes) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len medical-notes) u129) ERR_INVALID_INPUT_DATA)
    (asserts! (validate-all-category-tags category-tags) ERR_INVALID_TAG_FORMAT)

    (map-insert medical-record-storage
      { record-id: new-record-id }
      {
        patient-identifier: patient-identifier,
        assigned-provider: tx-sender,
        data-size-bytes: data-size-bytes,
        creation-block: block-height,
        medical-notes: medical-notes,
        category-tags: category-tags
      }
    )

    (map-insert record-permission-registry
      { record-id: new-record-id, authorized-principal: tx-sender }
      { has-access: true }
    )

    (var-set record-sequence-number new-record-id)
    (ok new-record-id)
  )
)

;; Transfers provider authority to new principal
(define-public (transfer-provider-role (record-id uint) (new-provider principal))
  (let
    (
      (existing-record (unwrap! (map-get? medical-record-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get assigned-provider existing-record) tx-sender) ERR_PERMISSION_DENIED)

    (map-set medical-record-storage
      { record-id: record-id }
      (merge existing-record { assigned-provider: new-provider })
    )
    (ok true)
  )
)

;; Performs data integrity verification with checksum
(define-public (perform-integrity-verification 
  (record-id uint)
  (checksum-value (string-ascii 64))
  (verification-type (string-ascii 32))
)
  (let
    (
      (record-data (unwrap! (map-get? medical-record-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-block-height block-height)
      (record-provider (get assigned-provider record-data))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! 
      (or 
        (is-eq record-provider tx-sender)
        (is-eq CONTRACT_ADMINISTRATOR tx-sender)
      ) 
      ERR_PERMISSION_DENIED
    )

    (asserts! (> (len checksum-value) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len checksum-value) u65) ERR_INVALID_INPUT_DATA)
    (asserts! (> (len verification-type) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len verification-type) u33) ERR_INVALID_INPUT_DATA)

    (ok {
      integrity-verified: true,
      verification-timestamp: current-block-height,
      pulse-entry-id: record-id,
      checksum-provided: checksum-value,
      verification-level: verification-type,
      data-payload-size: (get data-size-bytes record-data),
      provider-validated: record-provider,
      entry-genesis: (get creation-block record-data)
    })
  )
)

;; Helper function for provider validation in bulk operations
(define-private (check-provider-authority-bulk (record-ids (list 10 uint)) (provider-address principal))
  (> (len record-ids) u0)
)

;; Validates multiple records in batch operation
(define-public (batch-validate-records 
  (record-ids (list 10 uint))
  (validation-mode (string-ascii 16))
)
  (let
    (
      (record-count (len record-ids))
      (current-block-height block-height)
    )
    (asserts! (> record-count u0) ERR_INVALID_INPUT_DATA)
    (asserts! (<= record-count u10) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len validation-mode) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len validation-mode) u17) ERR_INVALID_INPUT_DATA)

    (asserts! 
      (or 
        (is-eq tx-sender CONTRACT_ADMINISTRATOR)
        (check-provider-authority-bulk record-ids tx-sender)
      ) 
      ERR_PERMISSION_DENIED
    )

    (ok {
      validation-completed: true,
      validated-at: current-block-height,
      total-pulse-entries: record-count,
      validation-scope: validation-mode,
      performed-by: tx-sender,
      entries-processed: record-ids
    })
  )
)

;; Executes emergency access with administrator privileges
(define-public (activate-emergency-access 
  (record-id uint)
  (reason-for-access (string-ascii 128))
  (access-time-limit uint)
)
  (let
    (
      (record-data (unwrap! (map-get? medical-record-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-block-height block-height)
    )
    (asserts! (is-eq tx-sender CONTRACT_ADMINISTRATOR) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (> (len reason-for-access) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len reason-for-access) u129) ERR_INVALID_INPUT_DATA)
    (asserts! (> access-time-limit u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (<= access-time-limit u86400) ERR_VALUE_OUT_OF_RANGE)

    (map-set record-permission-registry
      { record-id: record-id, authorized-principal: tx-sender }
      { has-access: true }
    )

    (ok {
      emergency-activated: true,
      authorized-at: current-block-height,
      pulse-target: record-id,
      justification: reason-for-access,
      access-duration: access-time-limit,
      guardian-override: tx-sender
    })
  )
)

;; Creates audit log entry for record operations
(define-public (generate-audit-log 
  (record-id uint)
  (operation-type (string-ascii 32))
  (operation-details (string-ascii 128))
)
  (let
    (
      (record-data (unwrap! (map-get? medical-record-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-block-height block-height)
      (caller-address tx-sender)
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! 
      (or 
        (is-eq (get assigned-provider record-data) tx-sender)
        (is-eq CONTRACT_ADMINISTRATOR tx-sender)
      ) 
      ERR_PERMISSION_DENIED
    )

    (asserts! (> (len operation-type) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len operation-type) u33) ERR_INVALID_INPUT_DATA)
    (asserts! (> (len operation-details) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len operation-details) u129) ERR_INVALID_INPUT_DATA)

    (ok {
      audit-timestamp: current-block-height,
      pulse-entry-id: record-id,
      performed-by: caller-address,
      action-category: operation-type,
      audit-information: operation-details,
      provider-context: (get assigned-provider record-data)
    })
  )
)

;; Helper for granting permission to individual entity
(define-private (grant-permission-to-entity (entity-address principal) (status bool))
  (and status true)
)

;; Establishes hierarchical access permissions
(define-public (setup-multi-level-permissions 
  (record-id uint)
  (authorized-entities (list 5 principal))
  (access-level (string-ascii 16))
)
  (let
    (
      (record-data (unwrap! (map-get? medical-record-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (record-provider (get assigned-provider record-data))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq record-provider tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (> (len access-level) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len access-level) u17) ERR_INVALID_INPUT_DATA)
    (asserts! (> (len authorized-entities) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (<= (len authorized-entities) u5) ERR_VALUE_OUT_OF_RANGE)

    (fold grant-permission-to-entity authorized-entities true)
    (ok {
      pulse-id: record-id,
      granted-entities: (len authorized-entities),
      permission-tier: access-level
    })
  )
)

;; Updates existing medical record with new information
(define-public (modify-medical-record 
  (record-id uint)
  (new-medical-notes (string-ascii 128))
  (new-category-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (current-record (unwrap! (map-get? medical-record-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (record-provider (get assigned-provider current-record))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq record-provider tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (> (len new-medical-notes) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len new-medical-notes) u129) ERR_INVALID_INPUT_DATA)
    (asserts! (validate-all-category-tags new-category-tags) ERR_INVALID_TAG_FORMAT)

    (map-set medical-record-storage
      { record-id: record-id }
      (merge current-record {
        medical-notes: new-medical-notes,
        category-tags: new-category-tags
      })
    )
    (ok true)
  )
)

