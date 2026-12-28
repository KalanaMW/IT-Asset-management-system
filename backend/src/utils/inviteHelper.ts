/**
 * Policy 4.5: Atomic single-use invite redemption helper shared by /api/auth/register
 * and /api/invites/redeem to prevent TOCTOU race reuse without code duplication.
 */
export async function claimInviteAtomically(
  tx: any,
  code: string,
  notFoundStatus: 400 | 404 = 400,
): Promise<{ id: string; role: string }> {
  const now = new Date();
  const invite = await tx.inviteCode.findUnique({ where: { code } });
  if (!invite) throw Object.assign(new Error('Invalid invite code'), { status: notFoundStatus });
  if (invite.usedAt) throw Object.assign(new Error('Invite already used'), { status: 409 });
  if (now > invite.expiresAt) throw Object.assign(new Error('Invite expired'), { status: 400 });

  const claimResult = await tx.inviteCode.updateMany({
    where: { id: invite.id, usedAt: null, expiresAt: { gt: now } },
    data: { usedAt: now, usedBy: 'claiming' },
  });
  if (claimResult.count !== 1) {
    throw Object.assign(new Error('Invite already used'), { status: 409 });
  }

  return { id: invite.id, role: invite.role };
}
