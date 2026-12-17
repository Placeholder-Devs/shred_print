// ZeroTrace single-use ephemeral print pickup authorization policy.
// Enforces the 4 mandatory Cedar rules from README.md:
//   1. Single-print enforcement: max_prints == 1 and print_count < 1
//   2. Explicit owner approval: owner_approved == true
//   3. Attempt lockout: failed_attempts < max_attempts
//   4. TTL validity: context.now < resource.expires_at
permit(
    principal,
    action == ZeroTrace::Action::"PickupPrintJob",
    resource
)
when {
    resource.max_prints == 1 &&
    resource.print_count >= 0 &&
    resource.print_count < 1 &&
    resource.owner_approved == true &&
    resource.failed_attempts >= 0 &&
    resource.failed_attempts < resource.max_attempts &&
    context.now < resource.expires_at
};
