# Chat workspace: clean-room UX specification

The goal is comparable task flow, not AWS API compatibility: a user should be able to open a workspace, ask a scoped question, inspect cited evidence beside the conversation, and understand which actions have happened or still need attention.

## Reference boundary

The design was derived from [AWS's public interface guide](https://docs.aws.amazon.com/quick/latest/userguide/desktop-interface.html), [the November Web announcement](https://aws.amazon.com/about-aws/whats-new/2026/11/aws-quick-launches-new-web-experience-updated-browser-extension-microsoft-365-add-ins/), and [public chat and flow screenshots](https://aws.amazon.com/blogs/machine-learning/new-in-aws-quick-more-capable-flows-an-updated-web-experience-and-agents-that-work-together/). The implementation brief specifies observable navigation, states, and task order only. The implementation uses its own HTML, CSS, JavaScript, icons, colors and examples. No AWS product source, network protocol, artwork, or signed-in workspace was inspected or copied.

## First UX slice

| Surface | Behavior to match | Acceptance |
| --- | --- | --- |
| Navigation | Compact left rail; separate primary tools from conversation history; profile entry stays at the bottom; overflow lives under More. | Active location is announced and visually distinct; all links or controls have keyboard access; unavailable sections state that they are not implemented. |
| Chat | Start in the composer, then keep the same conversation in view as the composer moves below the response. Scope and recent conversation state should not be buried behind settings. | A keyboard user can submit a valid example, continue reading, start a new chat, and return to a recent chat. Do not simulate real identity, model completions, attachments, or cloud connections. |
| Sources | Select a reference to open the associated local evidence beside the chat, without navigating away. | Each sample citation opens the exact supporting excerpt; the chat remains intact; the side pane is dismissible, using a dialog at narrow widths. |
| Activity | Reveal execution details on demand without leaving the current task. | The preview records only actual local interactions. In production, approval, cancellation, failure, and unknown outcomes must be separate states; no green status for a missing result. |
| Small screens | Show one task at a time. Use a menu drawer and a source dialog instead of compressing three columns. | At 390 CSS pixels the page has no horizontal overflow; keyboard focus stays inside an open modal and returns to its trigger on close; Escape works. Check desktop at 1440 CSS pixels and respect reduced motion. |

## Next milestones

1. Static prototype with synthetic evidence, not connected to the Rust service. Demonstrate the interaction before choosing backend or UI dependencies.
2. Restart-safe state and server-enforced permission boundaries. Bind citations and search to the user's authorized scope on the server; prove cross-tenant denial with real runtime tests.
3. Add one real, read-only local connector and a sourced question from start to finish. Missing sources, connection failure, and empty data have distinct UI states.
4. Add actual activity records and cited research output. A flow editor, dashboard authoring and apps are separate milestones, not placeholder promises.

See [roadmap and progress](roadmap.md).
