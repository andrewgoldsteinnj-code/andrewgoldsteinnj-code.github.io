// Generated from build/steps.json by build/record.mjs. Do not edit by hand.
window.DEMO = {
 "recorded": "2026-12-07",
 "steps": [
  {
   "id": "intro",
   "kind": "card",
   "title": "AI Vendor Risk Questionnaire: walkthrough",
   "caption": "Before a business buys an AI tool, someone has to ask the vendor the right questions.",
   "bullets": [
    "A questionnaire and a scorer for AI vendors, especially ones whose product can take actions.",
    "Both vendors shown are fictional samples.",
    "Built with Claude Code, reviewed by Andrew Goldstein."
   ],
   "narration": "Before a business buys an AI tool, someone has to ask the vendor the right questions. This is a questionnaire and a scorer for AI vendors, especially ones whose product can take actions. Both vendors in this demo are fictional."
  },
  {
   "id": "questions",
   "kind": "shot",
   "title": "1. Questions where yes is the safe answer",
   "caption": "34 questions in 7 areas. Each is written so yes is the lower-risk answer. Some are hard stops.",
   "detail": "A hard stop must be fixed or formally accepted before approval. These three cover training on your data, limiting which tools an agent can use, and logging every tool call.",
   "narration": "There are thirty four questions in seven areas. Every question is written so that yes is the lower risk answer. Some are hard stops, which must be fixed or formally accepted before approval. Here are three. Training on your data, limits on which tools an agent can use, and a log of every tool call."
  },
  {
   "id": "answers",
   "kind": "shot",
   "title": "2. A fictional vendor answers",
   "caption": "Scout, a fictional agent platform, answers partly or no, with a note on each.",
   "detail": "Answers are yes, partial, no, unknown or na. A missing answer counts as unknown, which scores like no.",
   "narration": "Here is how a fictional agent platform called Scout answered. Training is only partly off, and not in the contract. Tools are on for every agent. Only final messages are logged, not tool calls."
  },
  {
   "id": "score",
   "kind": "shot",
   "title": "3. The scorer: tier and hard stops",
   "caption": "Scout rates High because of the hard stops, with a weighted risk of 60.1%.",
   "detail": "The scorer is one Python file using only the standard library. Each hard stop comes with the vendor's own note.",
   "narration": "The scorer is one small Python file with no packages. It rates Scout high, because of the hard stops, at about sixty percent weighted risk. Each hard stop is listed with the vendor's own note."
  },
  {
   "id": "areas",
   "kind": "shot",
   "title": "4. Risk by area",
   "caption": "Agent and tool permissions is the worst area at 89.3%, then model and training at 83.3%.",
   "detail": "The report also lists every gap, biggest first, with its NIST AI RMF and ISO/IEC 42001 reference.",
   "narration": "The report also shows risk by area. Agent and tool permissions is the worst, at eighty nine percent. Model and training comes next."
  },
  {
   "id": "contrast",
   "kind": "shot",
   "title": "5. A lower-risk vendor for contrast",
   "caption": "ClearPath, a fictional meeting summarizer that takes no actions, rates Medium with no hard stops.",
   "detail": "The two examples show the range of the scorer.",
   "narration": "For contrast, a fictional meeting summarizer that takes no actions rates medium, with no hard stops."
  },
  {
   "id": "evidence",
   "kind": "card",
   "title": "What backs this up",
   "caption": "The checks behind the demo.",
   "bullets": [
    "32 automated tests pass. They were run while making this recording.",
    "A test checks that the example reports match what the scorer produces.",
    "Each of the 21 NIST AI RMF subcategories used was read in the NIST text on 2026-12-07. Which one best fits a question is judgment."
   ],
   "narration": "The tests pass, and one of them checks that the example reports match what the scorer produces. Each framework subcategory used was read in the NIST text. Which one best fits a question is judgment."
  },
  {
   "id": "limits",
   "kind": "card",
   "title": "Known limits",
   "caption": "What this does not do.",
   "bullets": [
    "Weights, tier cut points and hard stops are one practitioner's judgment, not calibrated against real vendor reviews.",
    "A vendor's yes is a claim. This tool does not check evidence.",
    "Not legal advice. Contract and AI-law questions need counsel.",
    "Built with Claude Code, reviewed by Andrew Goldstein."
   ],
   "narration": "The limits. The weights, tiers and hard stops are one person's judgment, and have not been calibrated against real reviews. A vendor's yes is a claim, and this tool does not check evidence. It is not legal advice."
  }
 ]
};
