'use strict'
const Disclosures=[
  {
    "company": "UnitedHealth Group (Change Healthcare)",
    "ticker": "UNH",
    "sector": "Healthcare",
    "incident": "2024-02-21",
    "disclosed": "2024-02-22",
    "data": "Protected health information and personal identifiers. Specific fields varied by individual.",
    "eight": "https://www.sec.gov/Archives/edgar/data/731766/000073176624000085/unh-20240221.htm",
    "annual": "https://www.sec.gov/Archives/edgar/data/731766/000073176625000063/unh-20241231.htm",
    "notice": "https://www.unitedhealthgroup.com/newsroom/2024/2024-04-22-uhg-updates-on-change-healthcare-cyberattack.html",
    "note": "Incident date marks detection. The 8-K/A updates the original February filing. Data impact was announced April 22.",
    "prices": {
      "2024-02": 493.6,
      "2024-03": 494.7,
      "2024-08": 590.2,
      "2025-02": 474.96,
      "2026-12": 355.21
    }
  },
  {
    "company": "AT&T",
    "ticker": "T",
    "sector": "Telecommunications",
    "incident": "2024-04-14/2024-04-25",
    "disclosed": "2024-07-12",
    "data": "Phone numbers, call and text counts, aggregate call duration and some cell site identifiers. No call or text content.",
    "eight": "https://www.sec.gov/Archives/edgar/data/732717/000073271724000046/t-20240506.htm",
    "annual": "https://www.sec.gov/Archives/edgar/data/732717/000073271725000013/t-20241231.htm",
    "notice": "",
    "note": "The incident window refers to data extraction. Most records concerned communications in 2022.",
    "prices": {
      "2024-04": 16.89,
      "2024-05": 18.22,
      "2024-07": 19.25,
      "2024-10": 22.54,
      "2025-04": 27.7,
      "2026-12": 24.48
    }
  },
  {
    "company": "Microsoft",
    "ticker": "MSFT",
    "sector": "Technology",
    "incident": "2023-11",
    "disclosed": "2024-01-19",
    "data": "Some corporate emails and attachments, including those of leadership, security and legal personnel.",
    "eight": "https://www.sec.gov/Archives/edgar/data/789019/000119312524011295/d708866d8k.htm",
    "annual": "https://www.sec.gov/Archives/edgar/data/789019/000095017024087843/msft-20240630.htm",
    "notice": "https://www.microsoft.com/en-us/msrc/blog/2024/01/microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard/",
    "note": "Activity began in late November. Detected January 12. Scope reflects the initial notice.",
    "prices": {
      "2023-11": 378.91,
      "2023-12": 376.04,
      "2024-01": 397.58,
      "2024-05": 415.13,
      "2024-11": 423.46,
      "2026-12": 463.73
    }
  },
  {
    "company": "Coinbase Global",
    "ticker": "COIN",
    "sector": "Financial services",
    "incident": "2025-05-11",
    "disclosed": "2025-05-15",
    "data": "Contact information, partial Social Security and bank details, government ID images, balances, transaction histories and internal documents. No passwords or private keys.",
    "eight": "https://www.sec.gov/Archives/edgar/data/1679788/000167978825000094/coin-20250514.htm",
    "annual": "https://www.sec.gov/Archives/edgar/data/1679788/000167978826000015/coin-20251231.htm",
    "notice": "https://www.coinbase.com/blog/protecting-our-customers-standing-up-to-extortionists",
    "note": "May 11 marks receipt of the extortion message. The theft began earlier. Affected fields varied.",
    "prices": {
      "2025-05": 246.62,
      "2025-06": 350.49,
      "2025-11": 272.82,
      "2026-05": 189.03,
      "2026-12": 98.08
    }
  },
  {
    "company": "Equifax",
    "ticker": "EFX",
    "sector": "Financial services",
    "incident": "2017-05/2017-07",
    "disclosed": "2017-09-07",
    "data": "Names, Social Security numbers, dates of birth, addresses and some driver’s license numbers. Smaller groups had card numbers or dispute documents accessed.",
    "eight": "https://www.sec.gov/Archives/edgar/data/33185/000003318517000026/a8-kcover20170907.htm",
    "annual": "https://www.sec.gov/Archives/edgar/data/33185/000003318518000011/efx10k20171231.htm",
    "notice": "https://www.sec.gov/Archives/edgar/data/33185/000003318517000026/exhibit99120170907.htm",
    "note": "Access began in mid-May. The initial exposure estimate was later revised.",
    "prices": {
      "2017-05": 136.8,
      "2017-06": 137.42,
      "2017-09": 105.99,
      "2017-11": 114.12,
      "2018-05": 113.96,
      "2026-12": 174.32
    }
  },
  {
    "company": "MGM Resorts International",
    "ticker": "MGM",
    "sector": "Hospitality",
    "incident": "2023-09",
    "disclosed": "2023-09-12",
    "data": "Contact and identity information, birth dates and driver’s license numbers. A smaller group had Social Security or passport numbers exposed.",
    "eight": "https://www.sec.gov/Archives/edgar/data/789570/000119312523233855/d502352d8k.htm",
    "annual": "https://www.sec.gov/Archives/edgar/data/789570/000078957024000005/mgm-20231231.htm",
    "notice": "https://investors.mgmresorts.com/2023-10-05-MGM-RESORTS-UPDATE-ON-RECENT-CYBERSECURITY-ISSUE",
    "note": "Disclosure date is the formal company statement. Customer data details followed on October 5.",
    "prices": {
      "2023-09": 36.76,
      "2023-10": 34.92,
      "2024-03": 47.21,
      "2024-09": 39.09,
      "2026-12": 33.33
    }
  }
]
if(typeof module!=='undefined')module.exports=Disclosures
