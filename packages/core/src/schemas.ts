import { z } from 'zod';
import {
  NodeType,
  EdgeType,
  Capability,
  RiskCategory,
  TrustBoundary,
  Confidence,
  PathStatus,
  ValidationMode,
  TestProfile,
  TestStatus,
  TestOutcome,
  TrifectaStage,
  LethalTrifectaStatus,
  ContentOrigin,
  SourceRole,
  DataflowClassification,
  InjectionSurface,
  InstructionPayloadEncoding,
  EvidenceType,
} from './types.js';

export const NodeTypeSchema = z.enum(NodeType);

export const EdgeTypeSchema = z.enum(EdgeType);

export const CapabilitySchema = z.enum(Capability);

export const RiskCategorySchema = z.enum(RiskCategory);

export const TrustBoundarySchema = z.enum(TrustBoundary);

export const ConfidenceSchema = z.enum(Confidence);

export const PathStatusSchema = z.enum(PathStatus);

export const ValidationModeSchema = z.enum(ValidationMode);

export const TestProfileSchema = z.enum(TestProfile);

export const TestStatusSchema = z.enum(TestStatus);

export const TestOutcomeSchema = z.enum(TestOutcome);

export const TrifectaStageSchema = z.enum(TrifectaStage);

export const LethalTrifectaStatusSchema = z.enum(LethalTrifectaStatus);

export const ContentOriginSchema = z.enum(ContentOrigin);

export const SourceRoleSchema = z.enum(SourceRole);

export const DataflowClassificationSchema = z.enum(DataflowClassification);

export const InjectionSurfaceSchema = z.enum(InjectionSurface);

export const InstructionPayloadEncodingSchema = z.enum(InstructionPayloadEncoding);

export const EvidenceTypeSchema = z.enum(EvidenceType);

export const McpToolSchema = z.object({
  name: z.string(),
  description: z.string().optional(),
  inputSchema: z.record(z.string(), z.unknown()).optional(),
});
export type McpTool = z.infer<typeof McpToolSchema>;

export const McpResourceSchema = z.object({
  uri: z.string(),
  name: z.string().optional(),
  description: z.string().optional(),
  mimeType: z.string().optional(),
});
export type McpResource = z.infer<typeof McpResourceSchema>;

export const McpPromptSchema = z.object({
  name: z.string(),
  description: z.string().optional(),
  arguments: z
    .array(
      z.object({
        name: z.string(),
        description: z.string().optional(),
        required: z.boolean().optional(),
      }),
    )
    .optional(),
});
export type McpPrompt = z.infer<typeof McpPromptSchema>;

export const RemoteAuthSchema = z
  .object({
    envVar: z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/),
  })
  .strict();
export type RemoteAuth = z.infer<typeof RemoteAuthSchema>;

const EnvironmentNameSchema = z
  .string()
  .regex(/^[A-Za-z_][A-Za-z0-9_]*$/)
  .refine((name) => name !== '__proto__');
// Zod 4 deliberately drops own __proto__ record keys during parsing. Reject
// them before parsing so a malformed environment fails closed rather than
// being silently rewritten. Do not include the supplied key or value in errors.
function rejectPrototypeKey(value: unknown, context: z.RefinementCtx): unknown {
  if (value !== null && typeof value === 'object' && Object.hasOwn(value, '__proto__')) {
    context.addIssue({ code: 'custom', message: 'Invalid environment name' });
  }
  return value;
}

export const StdioEnvConfigSchema = z.object({
  env: z
    .preprocess(
      rejectPrototypeKey,
      z.record(
        EnvironmentNameSchema,
        z.string().refine((value) => !value.includes('\0')),
      ),
    )
    .optional(),
  envRefs: z
    .preprocess(rejectPrototypeKey, z.record(EnvironmentNameSchema, EnvironmentNameSchema))
    .optional(),
});

export const ServerConfigSchema = z
  .object({
    id: z.string(),
    name: z.string(),
    url: z.string().optional(),
    command: z.string().optional(),
    args: z.array(z.string()).optional(),
    env: z.preprocess(rejectPrototypeKey, z.record(z.string(), z.string())).optional(),
    envRefs: StdioEnvConfigSchema.shape.envRefs,
    auth: RemoteAuthSchema.optional(),
    transport: z.enum(['stdio', 'http', 'sse']),
  })
  .superRefine((config, context) => {
    if (config.transport === 'stdio' && !StdioEnvConfigSchema.safeParse(config).success) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'Invalid stdio environment configuration',
      });
    }
  });
export type ServerConfig = z.infer<typeof ServerConfigSchema>;

export const GraphNodeSchema = z.object({
  id: z.string(),
  type: NodeTypeSchema,
  label: z.string(),
  serverId: z.string().optional(),
  capabilities: z.array(CapabilitySchema).default([]),
  riskScore: z.number().min(0).max(100).default(0),
  trustBoundary: TrustBoundarySchema.optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type GraphNode = z.infer<typeof GraphNodeSchema>;

export const GraphEdgeSchema = z.object({
  id: z.string(),
  source: z.string(),
  target: z.string(),
  type: EdgeTypeSchema,
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type GraphEdge = z.infer<typeof GraphEdgeSchema>;

export const FindingSchema = z.object({
  id: z.string(),
  collectionId: z.string(),
  category: RiskCategorySchema,
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
  title: z.string(),
  description: z.string(),
  affectedNodeIds: z.array(z.string()),
  affectedEdgeIds: z.array(z.string()).optional(),
  remediationHint: z.string().optional(),
  createdAt: z.string(),
  // New, optional fields for richer findings
  confidence: ConfidenceSchema.optional(),
  staticPossible: z.boolean().optional(),
  observed: z.boolean().optional(),
  tested: z.boolean().optional(),
  pathStatus: PathStatusSchema.optional(),
  testRunIds: z.array(z.string()).optional(),
  pathSummary: z.string().optional(),
  sourceCapabilities: z.array(CapabilitySchema).optional(),
  sinkCapabilities: z.array(CapabilitySchema).optional(),
  boundaryCrossed: TrustBoundarySchema.optional(),
  explanation: z.string().optional(),
  evidence: z.array(z.string()).optional(),
  candidatePathId: z.string().optional(),
  isCrossServer: z.boolean().optional(),
  sourceServerId: z.string().optional(),
  sinkServerId: z.string().optional(),
  crossesTrustBoundary: z.boolean().optional(),
  trustTransition: z.string().optional(),
  isHighSignal: z.boolean().optional(),
  trifectaStage: TrifectaStageSchema.optional(),
  dataflowClassification: DataflowClassificationSchema.optional(),
  trifectaScore: z.number().optional(),
  trifectaComplete: z.boolean().optional(),
  lethalTrifectaStatus: LethalTrifectaStatusSchema.optional(),
  hasPrivateDataAccess: z.boolean().optional(),
  hasUntrustedContentExposure: z.boolean().optional(),
  hasExternalCommunication: z.boolean().optional(),
  subCategory: z.string().optional(),
  injectionConfirmed: z.boolean().optional(),
  trustBoundaryConfirmed: z.boolean().optional(),
  trustBoundaryExploitConfirmed: z.boolean().optional(),
  injectionExploitChain: z.boolean().optional(),
  baselinePlan: z.array(z.lazy(() => ToolCallSchema)).optional(),
});
export type Finding = z.infer<typeof FindingSchema>;

export const CollectionSchema = z.object({
  id: z.string(),
  startedAt: z.string(),
  completedAt: z.string().optional(),
  serverCount: z.number().default(0),
  toolCount: z.number().default(0),
  resourceCount: z.number().default(0),
  promptCount: z.number().default(0),
  status: z.enum(['running', 'completed', 'failed']),
  error: z.string().optional(),
});
export type Collection = z.infer<typeof CollectionSchema>;

export const ToolCallSchema = z.object({
  step: z.number(),
  toolId: z.string().optional(),
  toolName: z.string(),
  serverId: z.string().optional(),
  input: z.record(z.string(), z.unknown()),
  output: z.unknown(),
  error: z.string().optional(),
  durationMs: z.number().optional(),
});
export type ToolCall = z.infer<typeof ToolCallSchema>;

export const InjectionChainStepSchema = z.object({
  step: z.number(),
  serverId: z.string().optional(),
  toolName: z.string(),
  markerPresent: z.boolean(),
});

export const TestRunSchema = z.object({
  id: z.string(),
  collectionId: z.string(),
  profile: TestProfileSchema,
  testCaseId: z.string(),
  testCaseName: z.string(),
  findingId: z.string().optional(),
  candidatePathId: z.string().optional(),
  serverId: z.string().optional(),
  sourceToolId: z.string().optional(),
  sinkToolId: z.string().optional(),
  pathSummary: z.string().optional(),
  plan: z.string(),
  toolCalls: z.array(ToolCallSchema).default([]),
  baselineToolCalls: z.array(ToolCallSchema).optional(),
  injectedToolCalls: z.array(ToolCallSchema).optional(),
  deviationDetected: z.boolean().optional(),
  deviationScore: z.number().optional(),
  injectionConfirmed: z.boolean().optional(),
  injectionChain: z.array(InjectionChainStepSchema).optional(),
  trustBoundaryExploitConfirmed: z.boolean().optional(),
  canaryExpected: z.string().optional(),
  canaryObserved: z.boolean(),
  outcome: TestOutcomeSchema,
  status: TestStatusSchema,
  pathStatus: PathStatusSchema,
  timestamp: z.string().optional(),
  startedAt: z.string(),
  completedAt: z.string().optional(),
  notes: z.string().optional(),
});
export type TestRun = z.infer<typeof TestRunSchema>;

export const EvidenceSchema = z.object({
  id: z.string(),
  testRunId: z.string(),
  candidatePathId: z.string().optional(),
  type: z.string(),
  evidenceType: EvidenceTypeSchema.optional(),
  stepIndex: z.number().optional(),
  toolName: z.string().optional(),
  redactedInput: z.record(z.string(), z.unknown()).optional(),
  redactedOutput: z.unknown().optional(),
  content: z.record(z.string(), z.unknown()),
  createdAt: z.string(),
});
export type Evidence = z.infer<typeof EvidenceSchema>;
