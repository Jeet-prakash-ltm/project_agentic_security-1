# Zero Trust Assessment - Required Roles & Permissions

The Zero Trust Assessment Function App authenticates to **Microsoft Graph** and
**Azure Resource Manager (ARM)** using its **system-assigned managed identity**.
Until the identity is granted the permissions below, individual collectors return
`available: false` (HTTP 200 with empty/unauthorized sections) instead of live data.

## Target identity

| Property | Value |
|---|---|
| Function App | `zero-trust-assessment` |
| Resource group | `LTIM-NETSEC-AGENTIC-RG01` |
| Subscription | `d9fd032b-1860-443b-a0a4-10f67bf0dd44` |
| Tenant | `28f91c7c-d50f-4c19-9a26-0504aca35c52` |
| Managed identity (principalId) | `ff601df6-4345-4a5f-b8a2-25ab60374b5c` |
| Identity type | SystemAssigned |

## 1. Microsoft Graph - Application permissions

These are **application** app roles granted to the managed identity on the
Microsoft Graph service principal. Granting them requires an operator who is
**Global Administrator** or **Privileged Role Administrator** (for application
permissions).

| Permission (app role) | App role ID | Used by / collector | Endpoint(s) |
|---|---|---|---|
| `Organization.Read.All` | `498476ce-e0fe-48b0-b801-37ba7e2685c6` | Tenant profile | `/organization` |
| `User.Read.All` | `df021288-bdef-4463-88db-98f22de89214` | Tenant profile, Identity | `/users` |
| `Group.Read.All` | `5b567255-7703-4780-807c-7be8301ae99b` | Tenant profile | `/groups` |
| `Application.Read.All` | `9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30` | Tenant profile, Apps | `/applications`, `/servicePrincipals` |
| `Policy.Read.All` | `246dd0d5-5bd0-4def-940b-0421030a5b68` | Conditional Access | `/identity/conditionalAccess/policies`, `/identity/conditionalAccess/namedLocations`, `/policies/identitySecurityDefaultsEnforcementPolicy`, `/policies/authenticationMethodsPolicy` |
| `RoleManagement.Read.Directory` | `483bed4a-2ad3-4361-a73b-c83ccdbdc53c` | Privileged access | `/directoryRoles`, `/roleManagement/directory/roleEligibilityScheduleInstances`, `/roleManagement/directory/roleAssignmentScheduleInstances` |
| `IdentityRiskyUser.Read.All` | `dc5007c0-2d7d-4c42-879c-2dab87571379` | Identity protection | `/identityProtection/riskyUsers` |
| `IdentityRiskEvent.Read.All` | `6e472fd1-ad78-48da-a0f0-97ab2c6b769e` | Identity protection | `/identityProtection/riskDetections` |
| `AccessReview.Read.All` | `d07a8cc0-3d51-4b77-b3b0-32704d1f69fa` | Access reviews | `/identityGovernance/accessReviews/definitions` |
| `AuditLog.Read.All` | `b0afded3-3588-46d8-8b3d-9842eff778da` | Sign-ins / audit | `/auditLogs/signIns`, `/auditLogs/directoryAudits` |
| `DeviceManagementManagedDevices.Read.All` | `2f51be20-0bb4-4fed-bf7b-db946066c75e` | Devices | `/deviceManagement/managedDevices` |
| `DeviceManagementConfiguration.Read.All` | `dc377aa6-52d8-4e23-b271-2a7ae04cedf3` | Device compliance | `/deviceManagement/deviceCompliancePolicies` |
| `DeviceManagementServiceConfig.Read.All` | `06a5fe6d-c49d-46a7-b082-56b1b14103c7` | Device enrollment | `/deviceManagement/deviceEnrollmentConfigurations` |
| `Device.Read.All` | `7438b122-aefc-4978-80ed-43db9fcc7715` | Devices | `/devices` |
| `InformationProtectionPolicy.Read.All` | `19da66cb-0fb0-4390-b071-ebc76a349482` | Data protection | `/security/informationProtection/sensitivityLabels`, `/security/dataSecurityAndGovernance/labels`, `/security/dataLossPreventionPolicies` |
| `SharePointTenantSettings.Read.All` | `83d4163d-a2d8-4d3b-9695-4ae3ca98f888` | SharePoint | `/admin/sharepoint/settings` |

Microsoft Graph service principal (tenant): `3a2f32c7-7b29-4a6e-afd8-1e7e3ef471bc`

## 2. Azure RBAC - control-plane roles (ARM)

The ARM collectors enumerate networking, compute, storage, Key Vault, Defender for
Cloud secure scores/assessments, policy, and diagnostic settings. Assign at
**subscription** scope. Requires **Owner** or **User Access Administrator** (with
`Microsoft.Authorization/roleAssignments/write` not blocked by ABAC).

| Role | Role definition ID | Required | Used by / collector |
|---|---|---|---|
| `Reader` | `acdd72a7-3385-48ef-bd42-f606fba81ae7` | Yes | Network, infrastructure, policy, role assignment and diagnostic inventory |
| `Security Reader` | `39bc4728-0917-49c7-9d2d-df7d5b2d1ce1` | Yes | Microsoft Defender for Cloud `secureScores`, `assessments` |
| `Log Analytics Reader` | `73c42c96-874c-492b-b04d-ab87d138a893` | Recommended | Log Analytics workspaces (`Microsoft.OperationalInsights/workspaces`) |
| `Monitoring Reader` | `43d0d8ad-25c7-4714-9337-8ba259a9fe05` | Recommended | `Microsoft.Insights/diagnosticSettings` |

## 3. Assignment procedures

### 3a. Microsoft Graph app roles (permission -> appRoleAssignment)

```bash
# Run as Global Administrator or Privileged Role Administrator.
TOKEN=$(az account get-access-token --resource https://graph.microsoft.com --query accessToken -o tsv)
GRAPH_SP=3a2f32c7-7b29-4a6e-afd8-1e7e3ef471bc
MI=ff601df6-4345-4a5f-b8a2-25ab60374b5c

for ROLE_ID in \
  498476ce-e0fe-48b0-b801-37ba7e2685c6 \
  df021288-bdef-4463-88db-98f22de89214 \
  5b567255-7703-4780-807c-7be8301ae99b \
  9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30 \
  246dd0d5-5bd0-4def-940b-0421030a5b68 \
  483bed4a-2ad3-4361-a73b-c83ccdbdc53c \
  dc5007c0-2d7d-4c42-879c-2dab87571379 \
  6e472fd1-ad78-48da-a0f0-97ab2c6b769e \
  d07a8cc0-3d51-4b77-b3b0-32704d1f69fa \
  b0afded3-3588-46d8-8b3d-9842eff778da \
  2f51be20-0bb4-4fed-bf7b-db946066c75e \
  dc377aa6-52d8-4e23-b271-2a7ae04cedf3 \
  06a5fe6d-c49d-46a7-b082-56b1b14103c7 \
  7438b122-aefc-4978-80ed-43db9fcc7715 \
  19da66cb-0fb0-4390-b071-ebc76a349482 \
  83d4163d-a2d8-4d3b-9695-4ae3ca98f888 ; do
  az rest --method post \
    --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$GRAPH_SP/appRoleAssignments" \
    --headers "Content-Type=application/json" \
    --body "{\"principalId\":\"$MI\",\"resourceId\":\"$GRAPH_SP\",\"appRoleId\":\"$ROLE_ID\"}"
done
```

### 3b. Azure RBAC roles

```bash
# Run as Owner or User Access Administrator.
SUB=d9fd032b-1860-443b-a0a4-10f67bf0dd44
MI=ff601df6-4345-4a5f-b8a2-25ab60374b5c

az role assignment create --assignee-object-id "$MI" --assignee-principal-type ServicePrincipal \
  --role acdd72a7-3385-48ef-bd42-f606fba81ae7 --scope "/subscriptions/$SUB"

az role assignment create --assignee-object-id "$MI" --assignee-principal-type ServicePrincipal \
  --role 39bc4728-0917-49c7-9d2d-df7d5b2d1ce1 --scope "/subscriptions/$SUB"

az role assignment create --assignee-object-id "$MI" --assignee-principal-type ServicePrincipal \
  --role 73c42c96-874c-492b-b04d-ab87d138a893 --scope "/subscriptions/$SUB"

az role assignment create --assignee-object-id "$MI" --assignee-principal-type ServicePrincipal \
  --role 43d0d8ad-25c7-4714-9337-8ba259a9fe05 --scope "/subscriptions/$SUB"
```

## 4. Verification

```bash
# Graph app roles assigned to the identity
az rest --method get \
  --uri "https://graph.microsoft.com/v1.0/servicePrincipals/ff601df6-4345-4a5f-b8a2-25ab60374b5c/appRoleAssignments"

# Azure RBAC roles assigned to the identity
az role assignment list --assignee ff601df6-4345-4a5f-b8a2-25ab60374b5c --all -o table
```

After granting, restart the Function App so a fresh managed-identity token is
acquired, then run a new assessment; collectors should return `available: true`.

## 5. Current status (as of this change)

No Graph app roles and no Azure RBAC roles are currently assigned to the managed identity.
The attempted grants from the signed-in operator `jeetp@ltimsec.com`
(object id `711ee388-dc33-4d7b-9e75-5b7d6cee9eea`) failed because that identity:

- has **no Entra directory roles** (Graph app-role grant returned
  `403 Authorization_RequestDenied`), and
- holds only ABAC-constrained `Contributor` / Foundry roles on the subscription
  (Azure role assignment returned `AuthorizationFailed` for
  `Microsoft.Authorization/roleAssignments/write`).

A **Global Administrator / Privileged Role Administrator** must run section 3a and
an **Owner / User Access Administrator** must run section 3b.
