;; Catalyst-Permission-Matrix-Protocol

;; Error code definitions for operational failures
(define-constant STATUS_RESOURCE_NOT_FOUND (err u301))
(define-constant STATUS_RESOURCE_DUPLICATE (err u302))
(define-constant STATUS_INVALID_LABEL (err u303))
(define-constant STATUS_VALUE_OUT_OF_RANGE (err u304))
(define-constant STATUS_UNAUTHORIZED_ACTION (err u305))
(define-constant STATUS_COORDINATE_ERROR (err u306))
(define-constant STATUS_BLOCKED_OPERATION (err u307))
(define-constant STATUS_PERMISSION_REQUIRED (err u308))
(define-constant STATUS_VALIDATION_ERROR (err u309))
(define-constant STATUS_PRINCIPAL_INVALID (err u310))
(define-constant STATUS_MONITOR_DUPLICATE (err u311))
(define-constant STATUS_MONITOR_NOT_FOUND (err u312))

;; Primary authority principal
(define-constant PROTOCOL_AUTHORITY tx-sender)

;; Incremental resource identifier tracker
(define-data-var resource-id-sequence uint u0)

;; Authorization registry for resource access control
(define-map authorization-records
  { resource-identifier: uint, principal-address: principal }
  { 
    is-authorized: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)

;; Monitoring subscriptions for resource observation
(define-map monitoring-registry
  { monitor-principal: principal, target-resource: uint }
  {
    monitoring-initiated: uint,
    last-monitoring-update: uint
  }
)

;; Primary resource storage structure
(define-map resource-registry
  { resource-identifier: uint }
  {
    resource-label: (string-ascii 64),
    controller-principal: principal,
    magnitude-value: uint,
    registration-height: uint,
    spatial-coordinate: (string-ascii 32),
    description-text: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)


;; Executes challenge-response authentication protocol
(define-public (execute-challenge-protocol (identifier uint) (challenge-value uint) (operation-label (string-ascii 32)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-identifier: identifier }) STATUS_RESOURCE_NOT_FOUND))
      (auth-data (unwrap! (map-get? authorization-records { resource-identifier: identifier, principal-address: tx-sender }) STATUS_PERMISSION_REQUIRED))
      (computed-response (+ identifier block-height (get magnitude-value resource-data)))
    )
    (asserts! (resource-exists-check identifier) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (has-authorization? identifier tx-sender) STATUS_PERMISSION_REQUIRED)
    (asserts! (> (len operation-label) u0) STATUS_INVALID_LABEL)
    (asserts! (< (len operation-label) u33) STATUS_INVALID_LABEL)
    (asserts! (> challenge-value u0) STATUS_VALIDATION_ERROR)
    (asserts! (is-eq (mod computed-response u1000) (mod challenge-value u1000)) STATUS_VALIDATION_ERROR)

    (map-set authorization-records
      { resource-identifier: identifier, principal-address: tx-sender }
      (merge auth-data { authorization-height: block-height })
    )
    (ok computed-response)
  )
)

;; Records operational activity for auditing
(define-public (record-operational-activity (identifier uint) (event-category (string-ascii 32)) (event-metadata (string-ascii 96)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-identifier: identifier }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check identifier) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (has-authorization? identifier tx-sender) STATUS_PERMISSION_REQUIRED)
    (asserts! (> (len event-category) u0) STATUS_INVALID_LABEL)
    (asserts! (< (len event-category) u33) STATUS_INVALID_LABEL)
    (asserts! (> (len event-metadata) u0) STATUS_INVALID_LABEL)
    (asserts! (< (len event-metadata) u97) STATUS_INVALID_LABEL)

    (map-set authorization-records
      { resource-identifier: identifier, principal-address: tx-sender }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok block-height)
  )
)

;; Emergency controller override by protocol authority
(define-public (authority-override-controller (identifier uint) (designated-controller principal) (override-reason (string-ascii 64)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-identifier: identifier }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_AUTHORITY) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (resource-exists-check identifier) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (is-valid-principal? designated-controller) STATUS_PRINCIPAL_INVALID)
    (asserts! (> (len override-reason) u0) STATUS_INVALID_LABEL)
    (asserts! (< (len override-reason) u65) STATUS_INVALID_LABEL)
    (asserts! (not (is-eq designated-controller (get controller-principal resource-data))) STATUS_VALIDATION_ERROR)

    (map-set resource-registry
      { resource-identifier: identifier }
      (merge resource-data { controller-principal: designated-controller })
    )
    (map-set authorization-records
      { resource-identifier: identifier, principal-address: designated-controller }
      {
        is-authorized: true,
        authorized-by: PROTOCOL_AUTHORITY,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Validates individual classification label format
(define-private (validate-single-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validates complete classification label collection
(define-private (validate-label-set (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter validate-single-label labels)) (len labels))
  )
)

;; Confirms resource existence in registry
(define-private (resource-exists-check (identifier uint))
  (is-some (map-get? resource-registry { resource-identifier: identifier }))
)

;; Validates controller ownership of resource
(define-private (is-resource-controller? (identifier uint) (principal-addr principal))
  (match (map-get? resource-registry { resource-identifier: identifier })
    resource-data (is-eq (get controller-principal resource-data) principal-addr)
    false
  )
)

;; Validates principal address format
(define-private (is-valid-principal? (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

;; Checks authorization status for resource access
(define-private (has-authorization? (identifier uint) (principal-addr principal))
  (match (map-get? authorization-records { resource-identifier: identifier, principal-address: principal-addr })
    auth-data (get is-authorized auth-data)
    false
  )
)

;; Checks if monitoring subscription exists
(define-private (monitoring-active? (identifier uint) (principal-addr principal))
  (is-some (map-get? monitoring-registry { monitor-principal: principal-addr, target-resource: identifier }))
)

;; Public query for authorization status
(define-read-only (query-authorization-status (identifier uint) (principal-addr principal))
  (ok (has-authorization? identifier principal-addr))
)

;; Registers new resource in the protocol
(define-public (register-new-resource (label (string-ascii 64)) (magnitude uint) (coordinate (string-ascii 32)) 
                                      (description (string-ascii 128)) (labels (list 10 (string-ascii 32))))
  (let
    (
      (next-identifier (+ (var-get resource-id-sequence) u1))
    )
    (asserts! (> (len label) u0) STATUS_INVALID_LABEL)
    (asserts! (< (len label) u65) STATUS_INVALID_LABEL)
    (asserts! (> magnitude u0) STATUS_VALUE_OUT_OF_RANGE)
    (asserts! (< magnitude u1000000000) STATUS_VALUE_OUT_OF_RANGE)
    (asserts! (> (len coordinate) u0) STATUS_COORDINATE_ERROR)
    (asserts! (< (len coordinate) u33) STATUS_COORDINATE_ERROR)
    (asserts! (> (len description) u0) STATUS_INVALID_LABEL)
    (asserts! (< (len description) u129) STATUS_INVALID_LABEL)
    (asserts! (validate-label-set labels) STATUS_INVALID_LABEL)

    (map-insert resource-registry
      { resource-identifier: next-identifier }
      {
        resource-label: label,
        controller-principal: tx-sender,
        magnitude-value: magnitude,
        registration-height: block-height,
        spatial-coordinate: coordinate,
        description-text: description,
        classification-labels: labels
      }
    )
    (map-insert authorization-records
      { resource-identifier: next-identifier, principal-address: tx-sender }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (var-set resource-id-sequence next-identifier)
    (ok next-identifier)
  )
)

;; Updates existing resource attributes
(define-public (update-resource-attributes (identifier uint) (new-label (string-ascii 64)) (new-magnitude uint) 
                                           (new-coordinate (string-ascii 32)) (new-description (string-ascii 128)) 
                                           (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-identifier: identifier }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check identifier) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (is-eq (get controller-principal resource-data) tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (> (len new-label) u0) STATUS_INVALID_LABEL)
    (asserts! (< (len new-label) u65) STATUS_INVALID_LABEL)
    (asserts! (> new-magnitude u0) STATUS_VALUE_OUT_OF_RANGE)
    (asserts! (< new-magnitude u1000000000) STATUS_VALUE_OUT_OF_RANGE)
    (asserts! (> (len new-coordinate) u0) STATUS_COORDINATE_ERROR)
    (asserts! (< (len new-coordinate) u33) STATUS_COORDINATE_ERROR)
    (asserts! (> (len new-description) u0) STATUS_INVALID_LABEL)
    (asserts! (< (len new-description) u129) STATUS_INVALID_LABEL)
    (asserts! (validate-label-set new-labels) STATUS_INVALID_LABEL)

    (map-set resource-registry
      { resource-identifier: identifier }
      (merge resource-data { 
        resource-label: new-label, 
        magnitude-value: new-magnitude, 
        spatial-coordinate: new-coordinate, 
        description-text: new-description, 
        classification-labels: new-labels 
      })
    )
    (ok true)
  )
)

;; Transfers controller role to new principal
(define-public (transfer-controller-role (identifier uint) (new-controller principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-identifier: identifier }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check identifier) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (is-resource-controller? identifier tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq new-controller tx-sender)) STATUS_VALIDATION_ERROR)
    (asserts! (is-valid-principal? new-controller) STATUS_PRINCIPAL_INVALID)

    (map-set resource-registry
      { resource-identifier: identifier }
      (merge resource-data { controller-principal: new-controller })
    )
    (map-set authorization-records
      { resource-identifier: identifier, principal-address: new-controller }
      {
        is-authorized: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Grants authorization to specified principal
(define-public (grant-resource-authorization (identifier uint) (recipient principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-identifier: identifier }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check identifier) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (is-resource-controller? identifier tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient tx-sender)) STATUS_VALIDATION_ERROR)

    (map-set authorization-records
      { resource-identifier: identifier, principal-address: recipient }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Revokes authorization from specified principal
(define-public (revoke-resource-authorization (identifier uint) (target principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-identifier: identifier }) STATUS_RESOURCE_NOT_FOUND))
      (auth-data (unwrap! (map-get? authorization-records { resource-identifier: identifier, principal-address: target }) STATUS_UNAUTHORIZED_ACTION))
    )
    (asserts! (resource-exists-check identifier) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (is-resource-controller? identifier tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq target tx-sender)) STATUS_VALIDATION_ERROR)

    (map-delete authorization-records { resource-identifier: identifier, principal-address: target })
    (if (monitoring-active? identifier target)
      (map-delete monitoring-registry { monitor-principal: target, target-resource: identifier })
      true
    )
    (ok true)
  )
)

;; Establishes monitoring subscription for resource
(define-public (establish-monitoring-subscription (identifier uint))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-identifier: identifier }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check identifier) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (has-authorization? identifier tx-sender) STATUS_PERMISSION_REQUIRED)
    (asserts! (not (monitoring-active? identifier tx-sender)) STATUS_MONITOR_DUPLICATE)

    (map-insert monitoring-registry
      { monitor-principal: tx-sender, target-resource: identifier }
      {
        monitoring-initiated: block-height,
        last-monitoring-update: block-height
      }
    )
    (ok true)
  )
)

;; Performs comprehensive resource validation
(define-public (execute-resource-validation (identifier uint))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-identifier: identifier }) STATUS_RESOURCE_NOT_FOUND))
      (controller-auth (map-get? authorization-records { resource-identifier: identifier, principal-address: (get controller-principal resource-data) }))
    )
    (asserts! (resource-exists-check identifier) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (is-resource-controller? identifier tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (is-some controller-auth) STATUS_PERMISSION_REQUIRED)
    (asserts! (and (> (len (get resource-label resource-data)) u0) (< (len (get resource-label resource-data)) u65)) STATUS_INVALID_LABEL)
    (asserts! (and (> (get magnitude-value resource-data) u0) (< (get magnitude-value resource-data) u1000000000)) STATUS_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get spatial-coordinate resource-data)) u0) (< (len (get spatial-coordinate resource-data)) u33)) STATUS_COORDINATE_ERROR)
    (asserts! (and (> (len (get description-text resource-data)) u0) (< (len (get description-text resource-data)) u129)) STATUS_INVALID_LABEL)
    (asserts! (validate-label-set (get classification-labels resource-data)) STATUS_INVALID_LABEL)
    (ok true)
  )
)


