/** Plan prices in whole euros per month. The checkout route charges these, never a client value. */
export const PLAN_PRICE_EUR = { free: 0, family: 10, office: 100 } as const;
export type Plan = keyof typeof PLAN_PRICE_EUR;
export type PaidPlan = Exclude<Plan, "free">;
export const isPaidPlan = (v: unknown): v is PaidPlan => v === "family" || v === "office";
