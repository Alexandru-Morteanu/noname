/**
 * Short screen recordings that show one fix step being done, keyed by finding code and step index
 * (0-based, the same order as `fix_steps`). The Doors page shows each one, collapsed, under its step.
 * The clips are examples on one router: the steps' words stay the instructions, the clip only shows what
 * "find HTTPS in the settings" looks like. Add a clip to `public/doors/` and one line here.
 */
export interface StepVisual {
  /** Index of the step the clip belongs to. */
  step: number;
  src: string;
  poster: string;
}

export const STEP_VISUALS: Record<string, StepVisual> = {
  // Overview → Administration → Secure Management → search "HTTPS" → switch HTTPS / SSL on (10 s)
  HTTP_ADMIN_CLEARTEXT: { step: 0, src: "/doors/router-https.mp4", poster: "/doors/router-https.jpg" },
};
