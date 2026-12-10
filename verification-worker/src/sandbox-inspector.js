/**
 * Extension contract for a future isolated package-inspection provider.
 * Implementations must return observed evidence; they must never fabricate a result.
 */
export class SandboxInspector {
  async inspectPackage(_request) {
    throw new Error('SandboxInspector.inspectPackage must be implemented by a sandbox provider.')
  }
}
