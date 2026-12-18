/**
 * Block Kit builders: small constructors that always produce valid shapes.
 * Every cap here is enforced offline by testkit/blockkit-lint.mjs: Slack
 * answers 200 OK for invalid blocks, so the lint is the only check.
 */

/** Header block. `text` must be plain text, at most 150 chars. */
export const header = (text) => ({ type: "header", text: { type: "plain_text", text, emoji: true } });

/** Section block with one mrkdwn text object (at most 3000 chars). */
export const textSection = (text) => ({ type: "section", text: { type: "mrkdwn", text } });

/** Section block with up to 10 `[label, value]` pairs, each rendered at most 2000 chars. */
export const fieldsSection = (fields) => ({
  type: "section",
  fields: fields.map(([label, value]) => ({ type: "mrkdwn", text: `*${label}*\n${value}` })),
});

/** Context block with one mrkdwn line (a context block holds at most 10 elements). */
export const contextLine = (text) => ({ type: "context", elements: [{ type: "mrkdwn", text }] });

/**
 * Button element. `text` at most 75 chars, `actionId` at most 255, `value` at
 * most 2000. `style` is only set when given (`primary` or `danger`); the
 * `confirm` dialog object is passed through as-is.
 */
export const button = ({ text, actionId, value = "", style, confirm }) => {
  const el = {
    type: "button",
    text: { type: "plain_text", text, emoji: true },
    action_id: actionId,
    value,
  };
  if (style !== undefined) el.style = style;
  if (confirm !== undefined) el.confirm = confirm;
  return el;
};

/** Actions block with up to 25 elements. */
export const actionsRow = (elements) => ({ type: "actions", elements });

/**
 * The stamped-decision card: keep the header and the section content of the
 * original card, add the decision header and a context line carrying what was
 * decided and when. The original blocks are not mutated.
 */
export function decisionBlocks(original, { headerText, line }) {
  return [
    header(headerText),
    ...(original || []).filter((b) => b.type === "section"),
    contextLine(line),
  ];
}
