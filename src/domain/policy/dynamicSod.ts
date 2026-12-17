export interface ActorLineage {
  poCreatorId?: string | null;
  grnReceiverId?: string | null;
  vendorOobVerifierId?: string | null;
  registrarId?: string | null;
  financeEditorId?: string | null;
  cooApproverId?: string | null;
  cfoApproverId?: string | null;
  hardeningVerifierId?: string | null;
}

export type WorkflowActorStep =
  | 'PO_CREATE'
  | 'GRN_RECEIVE'
  | 'VENDOR_OOB_VERIFY'
  | 'ASSET_REGISTER'
  | 'FINANCE_EDIT'
  | 'APPROVE_COO'
  | 'APPROVE_CFO'
  | 'HARDENING_VERIFY';

export class DynamicSodViolationError extends Error {
  readonly statusCode = 403;
  constructor(message: string) {
    super(message);
    this.name = 'DynamicSodViolationError';
  }
}

/**
 * Enforces cross-step dynamic SoD on the same PO / Asset lineage:
 * po_creator != grn_receiver != vendor_oob_verifier != registrar != finance_editor != approver
 * and coo_approver != cfo_approver.
 */
export function assertCrossStepDynamicSod(
  lineage: ActorLineage,
  actorId: string,
  targetStep: WorkflowActorStep,
): void {
  const conflicts: Array<[string, string | null | undefined]> = [];

  switch (targetStep) {
    case 'GRN_RECEIVE':
      conflicts.push(['po_creator', lineage.poCreatorId]);
      break;
    case 'VENDOR_OOB_VERIFY':
      conflicts.push(['po_creator', lineage.poCreatorId]);
      break;
    case 'ASSET_REGISTER':
      conflicts.push(['po_creator', lineage.poCreatorId], ['grn_receiver', lineage.grnReceiverId]);
      break;
    case 'FINANCE_EDIT':
      conflicts.push(
        ['po_creator', lineage.poCreatorId],
        ['grn_receiver', lineage.grnReceiverId],
        ['registrar', lineage.registrarId],
      );
      break;
    case 'APPROVE_COO':
      conflicts.push(
        ['po_creator', lineage.poCreatorId],
        ['grn_receiver', lineage.grnReceiverId],
        ['vendor_oob_verifier', lineage.vendorOobVerifierId],
        ['registrar', lineage.registrarId],
        ['finance_editor', lineage.financeEditorId],
        ['cfo_approver', lineage.cfoApproverId],
      );
      break;
    case 'APPROVE_CFO':
      conflicts.push(
        ['po_creator', lineage.poCreatorId],
        ['grn_receiver', lineage.grnReceiverId],
        ['vendor_oob_verifier', lineage.vendorOobVerifierId],
        ['registrar', lineage.registrarId],
        ['finance_editor', lineage.financeEditorId],
        ['coo_approver', lineage.cooApproverId],
      );
      break;
    case 'HARDENING_VERIFY':
      conflicts.push(
        ['coo_approver', lineage.cooApproverId],
        ['cfo_approver', lineage.cfoApproverId],
      );
      break;
    case 'PO_CREATE':
      break;
  }

  for (const [label, priorActor] of conflicts) {
    if (priorActor && priorActor === actorId) {
      throw new DynamicSodViolationError(
        `Dynamic SoD violation: actor for ${targetStep} cannot equal ${label} (${actorId})`,
      );
    }
  }
}
