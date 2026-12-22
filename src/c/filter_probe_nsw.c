/*
 * src/c/filter_probe_nsw.c - Multi-tenant Netsweeper / LanSchool probe,
 * deny URL parser, full category vocabulary, and second-tenant registration.
 */
#include "filter_probe_nsw.h"
#include "holt/filter_creds.h"
#include "filter_probe_secondtenant.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_CURL
#include <curl/curl.h>
#endif

#define NSW_CONNECT_TIMEOUT_MS 2000L
#define NSW_HTTP_TIMEOUT_MS    4000L
#define NSW_USER_AGENT         "Mozilla/5.0 Chrome/131.0.0.0"

/*
 * Verified live public Netsweeper filter nodes (checked 2026-12-20).
 * Dead NXDOMAIN nodes (filter.coopacademiescloud.netsweeper.com,
 * filter.loughboroughcloud.netsweeper.com, filter.webcheckuk.netsweeper.com)
 * are intentionally excluded.
 *
 * demo.netsweeper.com is the default tenant (strict TLS); it blocks porn.com
 * (cat 23) and allows example.com, casino.com, and reddit.com, which disagrees
 * with filter.wavenetcloud.netsweeper.com (blocks casino.com and reddit.com).
 *
 * Per-host TLS notes:
 * - filter.cloud.netsweeper.com presents a self-signed CN=localhost.localdomain
 *   certificate with SAN DNS:localhost.localdomain (no matching SAN).
 * - filter.ukcloud.netsweeper.com and filter.usacloud.netsweeper.com present
 *   matching Let's Encrypt YR2/YR1 leaf certificates without intermediate chain.
 * - filter.ukcloud8e.netsweeper.com presents a certificate whose SAN does not
 *   match filter.ukcloud8e.netsweeper.com (hostname mismatch).
 * Only those four hosts bypass TLS verification; all other hosts verify strictly.
 */
static const holt_fp_nsw_tenant g_nsw_tenants[] = {
	{
		.slug = "lanschool",
		.display_name = "LanSchool (demo)",
		.host = HOLT_NSW_DEFAULT_HOST,
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_b",
		.display_name = "LanSchool (wavenetcloud)",
		.host = "filter.wavenetcloud.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_c",
		.display_name = "LanSchool (crstcloud)",
		.host = "filter.crstcloud.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_d",
		.display_name = "LanSchool (eucloud)",
		.host = "filter.eucloud.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_e",
		.display_name = "LanSchool (lancashirecloud)",
		.host = "filter.lancashirecloud.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_f",
		.display_name = "LanSchool (ukcloud8)",
		.host = "filter.ukcloud8.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_g",
		.display_name = "LanSchool (usacloud8)",
		.host = "filter.usacloud8.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_h",
		.display_name = "LanSchool (wiscnetcloud)",
		.host = "filter.wiscnetcloud.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_i",
		.display_name = "LanSchool (ukcloud)",
		.host = "filter.ukcloud.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 1,
		.tls_note = "server omits Let's Encrypt YR2 intermediate certificate chain",
	},
	{
		.slug = "lanschool_j",
		.display_name = "LanSchool (usacloud)",
		.host = "filter.usacloud.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 1,
		.tls_note = "server omits Let's Encrypt YR1 intermediate certificate chain",
	},
	{
		.slug = "lanschool_k",
		.display_name = "LanSchool (cloud)",
		.host = "filter.cloud.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 1,
		.tls_note = "server presents self-signed CN=localhost.localdomain cert with no matching SAN",
	},
	{
		.slug = "lanschool_l",
		.display_name = "LanSchool (qaz80)",
		.host = "qaz80.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_m",
		.display_name = "LanSchool (qaz76)",
		.host = "qaz76.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_n",
		.display_name = "LanSchool (qaz77)",
		.host = "qaz77.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_o",
		.display_name = "LanSchool (qaz78)",
		.host = "qaz78.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_p",
		.display_name = "LanSchool (strata8)",
		.host = "strata8.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 0,
		.tls_note = NULL,
	},
	{
		.slug = "lanschool_q",
		.display_name = "LanSchool (ukcloud8e)",
		.host = "filter.ukcloud8e.netsweeper.com",
		.port = HOLT_NSW_DEFAULT_PORT,
		.insecure_tls = 1,
		.tls_note = "certificate hostname mismatch for filter.ukcloud8e.netsweeper.com",
	},
};

/*
 * Netsweeper category vocabulary rebuilt 2026-12-20 from the live deny-page
 * renderer oracle (788 official "has been categorized as:" names for IDs
 * 1..1200 plus 1328 -> "Casino"). IDs that render only a generic restricted
 * or system reason page with no category label (such as 81, 100, and 107)
 * are intentionally omitted so lookups emit HOLT_NSW_UNCAT_MARKER rather
 * than a fabricated name. Sorted ascending by ID for binary search.
 */
typedef struct nsw_cat_entry {
	int id;
	const char *name;
} nsw_cat_entry;

static const nsw_cat_entry g_nsw_renderer_cats[] = {
	{ 1, "Journals and Blogs" },
	{ 2, "Arts and Culture" },
	{ 3, "Nudity" },
	{ 4, "Criminal Skills" },
	{ 5, "Occult" },
	{ 6, "Match Making" },
	{ 7, "Substance Abuse" },
	{ 8, "Entertainment" },
	{ 9, "Extreme" },
	{ 10, "Gambling" },
	{ 11, "Games" },
	{ 12, "General News" },
	{ 13, "Hate Speech" },
	{ 14, "Humor" },
	{ 15, "Financial Services" },
	{ 16, "Job Search" },
	{ 17, "Adware" },
	{ 18, "Phishing" },
	{ 19, "Sales" },
	{ 20, "Government" },
	{ 21, "Viruses" },
	{ 22, "Health" },
	{ 23, "Pornography" },
	{ 24, "Sports" },
	{ 25, "Travel" },
	{ 26, "Religion" },
	{ 27, "Sex Education" },
	{ 28, "Search Engine" },
	{ 29, "Abortions" },
	{ 30, "Tobacco" },
	{ 31, "Technology" },
	{ 32, "Web Proxy" },
	{ 33, "Social Networking" },
	{ 34, "Intimate Apparel" },
	{ 35, "Web Storage" },
	{ 36, "Educational Games" },
	{ 37, "Portals" },
	{ 38, "Advertising" },
	{ 39, "Classifieds" },
	{ 40, "Under Construction" },
	{ 41, "Lifestyle Choices" },
	{ 42, "Pay to Surf" },
	{ 43, "Peer to Peer" },
	{ 44, "Matrimonial" },
	{ 45, "General" },
	{ 46, "Parked" },
	{ 47, "Redirector Page" },
	{ 48, "Phone Cards" },
	{ 49, "Remote Access Tools" },
	{ 50, "Education" },
	{ 51, "Real Estate" },
	{ 52, "Medication" },
	{ 53, "Web Email" },
	{ 54, "Web Chat" },
	{ 55, "Culinary" },
	{ 56, "Environmental" },
	{ 57, "Streaming Media" },
	{ 58, "Legal" },
	{ 59, "Infected Hosts" },
	{ 60, "Malicious Web Obfuscation" },
	{ 61, "Malware" },
	{ 62, "Ad Blocking" },
	{ 63, "Privacy" },
	{ 64, "References" },
	{ 65, "Vehicles" },
	{ 66, "Business" },
	{ 67, "HTTP Errors" },
	{ 68, "Open Mixed Content" },
	{ 69, "Adult Mixed Content" },
	{ 70, "Malware Hosts" },
	{ 71, "Phishing Hosts" },
	{ 72, "Content Server" },
	{ 73, "Copyright Infringement" },
	{ 74, "Body Modification" },
	{ 76, "Self Harm" },
	{ 77, "Bullying" },
	{ 79, "Age Restriction" },
	{ 98, "IWF NPI" },
	{ 99, "Categorization Disabled" },
	{ 102, "Filter Bypass List" },
	{ 103, "Override Filtering" },
	{ 109, "Database Error" },
	{ 110, "CleanFeed" },
	{ 111, "CTIRU" },
	{ 112, "Child Erotica" },
	{ 113, "Child Sexual Abuse" },
	{ 114, "Marijuana" },
	{ 115, "Hacking" },
	{ 116, "Military" },
	{ 117, "Web Hosting" },
	{ 118, "Translation" },
	{ 119, "Authentication Redirect" },
	{ 141, "Payment Gateway" },
	{ 142, "PIPCU" },
	{ 143, "Terrorism" },
	{ 160, "Alcohol" },
	{ 166, "Weapons" },
	{ 170, "Profanity" },
	{ 242, "Auxiliary List Error" },
	{ 243, "Intranet Servers" },
	{ 244, "Host is an IP" },
	{ 245, "Safe Search" },
	{ 246, "Network Timeout" },
	{ 247, "Malformed URL" },
	{ 248, "No Text" },
	{ 249, "Directory" },
	{ 250, "Search Keywords" },
	{ 252, "Network Unavailable" },
	{ 253, "Images" },
	{ 254, "New URL" },
	{ 257, "AIM" },
	{ 258, "OSCAR" },
	{ 259, "IRC" },
	{ 260, "Jabber" },
	{ 261, "MSN File Transfers" },
	{ 262, "Microsoft Messenger" },
	{ 263, "MySpaceIM" },
	{ 264, "Paltalk" },
	{ 265, "QQ" },
	{ 266, "Yahoo Messenger" },
	{ 267, "IMAP Incoming Mail" },
	{ 268, "Outgoing Mail" },
	{ 269, "POP3 Incoming Mail" },
	{ 270, "RTSP" },
	{ 271, "Real Player" },
	{ 272, "Winamp" },
	{ 273, "Windows Media Player" },
	{ 274, "iTunes" },
	{ 275, "File Transfer" },
	{ 276, "JAP" },
	{ 277, "News Groups" },
	{ 278, "PC Anywhere" },
	{ 279, "RDP" },
	{ 280, "SOCKS" },
	{ 281, "SSL/TLS" },
	{ 282, "Secure Shell" },
	{ 283, "AppleJuice" },
	{ 284, "Ares" },
	{ 285, "BearShare" },
	{ 286, "BitTorrent" },
	{ 287, "Direct Connect" },
	{ 288, "Gnutella" },
	{ 289, "Kazaa" },
	{ 290, "LimeWire" },
	{ 291, "Mute" },
	{ 292, "Napster" },
	{ 293, "OpenFT" },
	{ 294, "Soulseek" },
	{ 295, "eDonkey" },
	{ 296, "H.323 VOIP" },
	{ 297, "Roger Wilco" },
	{ 298, "SIP Internet Telephony" },
	{ 299, "Skype" },
	{ 300, "Ventrilo" },
	{ 301, "Hypertext Transfer" },
	{ 302, "Hypertext Transfer Secure" },
	{ 303, "Unknown Protocol" },
	{ 304, "Connect State" },
	{ 305, "DNS" },
	{ 306, "Selective Decryption" },
	{ 307, "Auth Event" },
	{ 308, "QUIC" },
	{ 309, "WhatsApp" },
	{ 310, "WhatsApp Voice" },
	{ 311, "Viber" },
	{ 312, "Tango" },
	{ 313, "WeChat" },
	{ 314, "OpenVPN" },
	{ 315, "PPTP" },
	{ 316, "Encrypted SNI" },
	{ 500, "Facebook Login" },
	{ 501, "Facebook Sign Up" },
	{ 502, "Facebook 3rd Party" },
	{ 503, "AOL Sign Up" },
	{ 504, "Facebook Sharing" },
	{ 505, "Facebook Like" },
	{ 506, "Facebook Comments" },
	{ 507, "Facebook Search" },
	{ 509, "Facebook Check" },
	{ 511, "Facebook News Auto Update" },
	{ 512, "Facebook Notifications" },
	{ 513, "Facebook Message Typing" },
	{ 514, "Facebook Messages/Chat" },
	{ 515, "Facebook Apps" },
	{ 516, "Facebook Picture Tagging" },
	{ 517, "Facebook Picture Edit" },
	{ 518, "Facebook More Comments" },
	{ 519, "Facebook Poke" },
	{ 520, "Facebook Add Friend" },
	{ 521, "Facebook Unfriend" },
	{ 522, "Facebook Report" },
	{ 523, "YouTube Search" },
	{ 524, "YouTube View Comments" },
	{ 525, "YouTube Video Upload" },
	{ 526, "YouTube Safe Mode" },
	{ 527, "YouTube Video Manager" },
	{ 528, "YouTube My Subscription" },
	{ 529, "YouTube History" },
	{ 530, "YouTube Annotations" },
	{ 531, "YouTube Share Options" },
	{ 532, "YouTube Add Video" },
	{ 533, "YouTube Like Video" },
	{ 534, "YouTube Dislike Video" },
	{ 536, "YouTube Subscription Removal" },
	{ 537, "YouTube Subscribe" },
	{ 539, "YouTube Country Changer" },
	{ 540, "YouTube Language Changer" },
	{ 541, "YouTube Browse Channel" },
	{ 542, "Instagram Comments" },
	{ 543, "Instagram Like" },
	{ 544, "Instagram Profile Edit" },
	{ 545, "Instagram Badges" },
	{ 546, "Google Plus Chat" },
	{ 547, "Google Plus Share" },
	{ 548, "Google Plus Images" },
	{ 549, "Google Plus Comments" },
	{ 550, "Google Plus Search" },
	{ 551, "Google Plus Settings" },
	{ 552, "Google Plus Notifications" },
	{ 553, "LinkedIn Login" },
	{ 554, "LinkedIn Notifications" },
	{ 555, "LinkedIn Search" },
	{ 556, "LinkedIn Job" },
	{ 557, "LinkedIn Contacts" },
	{ 558, "LinkedIn Profile" },
	{ 559, "LinkedIn Messages" },
	{ 560, "LinkedIn Connect" },
	{ 561, "LinkedIn Local Post" },
	{ 562, "LinkedIn Comments" },
	{ 563, "LinkedIn Share" },
	{ 564, "LinkedIn Like" },
	{ 565, "LinkedIn Unlike" },
	{ 566, "Tumblr Login" },
	{ 567, "Tumblr Sign Up" },
	{ 568, "Tumblr Text" },
	{ 569, "Tumblr Image" },
	{ 570, "Tumblr Like" },
	{ 571, "Tumblr Unlike" },
	{ 572, "Tumblr Message" },
	{ 573, "Tumblr Search" },
	{ 574, "Tumblr Settings" },
	{ 575, "Tumblr Apps" },
	{ 576, "Tumblr Follow" },
	{ 577, "Tumblr Unfollow" },
	{ 578, "Twitter Sign Up" },
	{ 579, "Twitter Login" },
	{ 580, "Twitter Search" },
	{ 581, "Twitter Follow" },
	{ 582, "Twitter Unfollow" },
	{ 583, "Twitter Retweet" },
	{ 584, "Twitter Create" },
	{ 585, "Twitter Delete" },
	{ 588, "Twitter Messages" },
	{ 589, "Twitter Account" },
	{ 590, "Reddit Login" },
	{ 591, "Reddit Sign Up" },
	{ 592, "Reddit Search" },
	{ 593, "Reddit Submit Link" },
	{ 594, "Reddit Submit Post" },
	{ 595, "Reddit Preferences" },
	{ 596, "Reddit Inbox" },
	{ 597, "Vimeo Login" },
	{ 598, "Vimeo Upload" },
	{ 599, "Vimeo Channels" },
	{ 600, "Vimeo Create" },
	{ 601, "Vimeo On Demand" },
	{ 602, "Vimeo Settings" },
	{ 603, "Vimeo Messages" },
	{ 604, "Vimeo Watch Later" },
	{ 605, "Vimeo Activity" },
	{ 606, "Vimeo Like and Dislike" },
	{ 607, "Vimeo Search" },
	{ 608, "Daily Motion Login" },
	{ 609, "Daily Motion Register" },
	{ 610, "Daily Motion Search" },
	{ 611, "Daily Motion Upload" },
	{ 612, "Daily Motion Following" },
	{ 613, "Daily Motion Browse" },
	{ 614, "Daily Motion Follow" },
	{ 615, "Daily Motion History" },
	{ 616, "Daily Motion Profile" },
	{ 617, "iCloud Numbers" },
	{ 618, "Daily Motion Filter" },
	{ 619, "Daily Motion Subscribe" },
	{ 620, "Daily Motion Comments" },
	{ 621, "Metacafe Login" },
	{ 622, "Metacafe Sign Up" },
	{ 623, "Metacafe Search" },
	{ 624, "Metacafe Upload" },
	{ 625, "Metacafe Favorites" },
	{ 626, "Metacafe Subscriptions" },
	{ 627, "Metacafe Account" },
	{ 628, "Metacafe Subscribe" },
	{ 629, "Metacafe Unsubscribe" },
	{ 630, "Break.com Login" },
	{ 631, "Break.com Sign Up" },
	{ 632, "Break.com Search" },
	{ 633, "Break.com Favorite" },
	{ 634, "Break.com Remove" },
	{ 635, "Break.com Comments" },
	{ 636, "Break.com Upload" },
	{ 637, "Break.com My Stuff" },
	{ 638, "Break.com Channels" },
	{ 639, "Niconico Login" },
	{ 640, "Niconico Sign Up" },
	{ 641, "Niconico Upload" },
	{ 642, "Niconico My List" },
	{ 643, "Niconico My Favorites" },
	{ 644, "Niconico My Uploads" },
	{ 645, "Niconico History" },
	{ 646, "Niconico Account" },
	{ 647, "Niconico Community" },
	{ 648, "Niconico Live" },
	{ 649, "Niconico Video Search" },
	{ 650, "Niconico My List Search" },
	{ 651, "Telly Search" },
	{ 652, "Telly Upload" },
	{ 653, "Telly Vidoes" },
	{ 654, "Yahoo Login" },
	{ 655, "Yahoo Video" },
	{ 656, "Yahoo News" },
	{ 658, "Yahoo Mail" },
	{ 659, "Gmail Login" },
	{ 660, "Google Maps" },
	{ 661, "Google Play Store" },
	{ 662, "Google Images" },
	{ 663, "Bing Images" },
	{ 664, "Bing Videos" },
	{ 665, "Bing Maps" },
	{ 666, "Bing News" },
	{ 667, "Microsoft Login" },
	{ 668, "Outlook Mail" },
	{ 671, "Ask Videos" },
	{ 679, "Lycos Images" },
	{ 680, "Lycos Videos" },
	{ 681, "Lycos News" },
	{ 683, "Lycos Weather" },
	{ 684, "Lycos Mail" },
	{ 685, "Orange Images" },
	{ 688, "Orange Preferences" },
	{ 689, "Yahoo Images" },
	{ 690, "Yahoo Local" },
	{ 691, "Yahoo Advanced" },
	{ 692, "Yahoo Preferences" },
	{ 693, "Baidu News" },
	{ 694, "Baidu Post Bar" },
	{ 695, "Baidu I-Know" },
	{ 696, "Baidu Music" },
	{ 697, "Baidu Figure+" },
	{ 698, "Baidu Videos" },
	{ 699, "Baidu Maps" },
	{ 700, "Baidu Encyclopedia" },
	{ 701, "Baidu Library" },
	{ 702, "Baidu Login" },
	{ 703, "DogPile Images" },
	{ 704, "DogPile Video" },
	{ 705, "DogPile News" },
	{ 706, "AOL Login" },
	{ 707, "AOL Search" },
	{ 708, "AOL Image Search" },
	{ 710, "AOL Favorites" },
	{ 711, "AOL Account" },
	{ 712, "AOL Video" },
	{ 714, "AOL Shopping" },
	{ 715, "ComCast Email" },
	{ 716, "ComCast Voice and Text" },
	{ 717, "ComCast Account" },
	{ 718, "ComCast Login" },
	{ 719, "ComCast TV Listings" },
	{ 720, "ComCast Security Control" },
	{ 721, "ComCast DVR Manager" },
	{ 722, "QQ Login" },
	{ 723, "QQ Register" },
	{ 724, "Office 365 Login" },
	{ 725, "Web.de Login" },
	{ 726, "Web.de Register" },
	{ 727, "Web.de Compose" },
	{ 728, "Web.de Unread" },
	{ 729, "Web.de Favorites" },
	{ 730, "Web.de Search" },
	{ 731, "Web.de Address Book" },
	{ 732, "Web.de Photo Album" },
	{ 733, "Web.de Online Storage" },
	{ 734, "Mail.ru Login" },
	{ 735, "Mail.ru Sign Up" },
	{ 736, "Mail.ru Compose" },
	{ 737, "Mail.ru Sent" },
	{ 738, "Mail.ru Drafts" },
	{ 739, "Mail.ru Spam" },
	{ 740, "Mail.ru Trash" },
	{ 741, "Mail.ru Contacts" },
	{ 742, "Mail.ru Files" },
	{ 743, "Mail.ru Account" },
	{ 744, "Mail.ru Calendar" },
	{ 745, "Mail.ru Search" },
	{ 746, "Mail.ru Move" },
	{ 747, "iCloud Login" },
	{ 748, "iCloud Mail" },
	{ 749, "iCloud Contacts" },
	{ 750, "iCloud Notes" },
	{ 751, "iCloud Calendar" },
	{ 752, "iCloud Reminders" },
	{ 753, "iCloud Find iPhone" },
	{ 754, "iCloud Pages" },
	{ 755, "Yandex Mail Compose" },
	{ 756, "Yandex Login" },
	{ 757, "Yandex Sent" },
	{ 758, "Yandex Trash" },
	{ 759, "Yandex Spam" },
	{ 760, "Yandex Mail Draft" },
	{ 761, "Yandex Disk" },
	{ 762, "Yandex Mail Contacts" },
	{ 764, "Yandex Mail Account" },
	{ 765, "Yandex Images" },
	{ 766, "Yandex Video" },
	{ 767, "Yandex Translate" },
	{ 769, "Yandex Maps" },
	{ 770, "Yandex Blogs" },
	{ 771, "Yandex Shopping" },
	{ 772, "Yandex News" },
	{ 773, "Yandex Online Storage" },
	{ 774, "Yandex Catalog" },
	{ 775, "Yandex Circle" },
	{ 776, "Yandex Real Estate" },
	{ 777, "Yandex Weather" },
	{ 778, "Yandex Search Friends" },
	{ 779, "Yandex Job Search" },
	{ 780, "Yandex Schedule" },
	{ 781, "Yandex TV Schedule" },
	{ 782, "Yandex Bank Services" },
	{ 783, "Yandex Photos" },
	{ 785, "Yandex Programs" },
	{ 786, "Webex Login" },
	{ 787, "Webex Profile" },
	{ 788, "Webex Account Settings" },
	{ 789, "Webex My Account" },
	{ 790, "Webex Meeting Settings" },
	{ 791, "Webex Chat Settings" },
	{ 792, "Webex Update Settings" },
	{ 793, "Webex Files" },
	{ 794, "Webex Downloads" },
	{ 795, "Webex Feedback" },
	{ 796, "Webex Support Notes" },
	{ 797, "Webex How to Videos" },
	{ 798, "Webex User Guides" },
	{ 799, "Webex FAQs" },
	{ 800, "Webex Contact Support" },
	{ 801, "Webex Knowledge Base" },
	{ 802, "Webex Schedule Meeting" },
	{ 803, "Webex Start Meeting" },
	{ 804, "GotoMeeting History" },
	{ 805, "GotoMeeting Settings" },
	{ 806, "GotoMeeting Support" },
	{ 807, "GotoMeeting Account" },
	{ 808, "GotoMeeting Host" },
	{ 809, "GotoMeeting Join" },
	{ 810, "OpenDrive Upload" },
	{ 811, "OpenDrive Download" },
	{ 812, "OpenDrive Request Files" },
	{ 813, "OpenDrive Create Folders" },
	{ 814, "OpenDrive Create Document" },
	{ 815, "OpenDrive Create Text File" },
	{ 816, "OpenDrive Create Spread Sheet" },
	{ 817, "OpenDrive Create Presentation" },
	{ 818, "OpenDrive Search" },
	{ 819, "OpenDrive View Trash" },
	{ 820, "OpenDrive Empty Trash" },
	{ 821, "OpenDrive Users" },
	{ 822, "OpenDrive Create User" },
	{ 823, "OpenDrive Edit User" },
	{ 824, "OpenDrive Delete User" },
	{ 825, "OpenDrive Account" },
	{ 826, "OpenDrive Applications" },
	{ 827, "DropBox Login" },
	{ 828, "DropBox Account" },
	{ 829, "DropBox Install" },
	{ 830, "DropBox Search" },
	{ 831, "DropBox Upload" },
	{ 832, "DropBox Photos" },
	{ 833, "DropBox Create" },
	{ 834, "DropBox Download" },
	{ 835, "DropBox Rename" },
	{ 836, "DropBox Move" },
	{ 837, "DropBox Delete" },
	{ 838, "DropBox Events" },
	{ 839, "DropBox Links" },
	{ 840, "Scribd Login" },
	{ 841, "Scribd Upload" },
	{ 842, "Scribd Search" },
	{ 843, "Scribd Explore" },
	{ 844, "Scribd Recently Read" },
	{ 845, "Scribd My Library" },
	{ 846, "Scribd Social Feeds" },
	{ 847, "Scribd My Uploads" },
	{ 848, "Scribd My Collections" },
	{ 849, "Scribd My Purchases" },
	{ 850, "Scribd My Stats" },
	{ 851, "Scribd Account" },
	{ 852, "Scribd Popup" },
	{ 854, "Scribd Save" },
	{ 855, "Scribd Following" },
	{ 856, "Scribd Add Note" },
	{ 857, "Scribd Embed" },
	{ 858, "Scribd Bookmark" },
	{ 861, "OneDrive Search" },
	{ 862, "OneDrive Recent Docs" },
	{ 863, "OneDrive All Photos" },
	{ 864, "OneDrive Shared" },
	{ 865, "OneDrive Recycle Bin" },
	{ 866, "OneDrive Manage Storage" },
	{ 867, "OneDrive Create Folder" },
	{ 868, "OneDrive Rename File" },
	{ 869, "OneDrive Move File" },
	{ 870, "OneDrive Delete Files" },
	{ 871, "OneDrive Word Online" },
	{ 872, "OneDrive Download Files" },
	{ 873, "Hightail Sign Up" },
	{ 874, "Hightail Send a File" },
	{ 875, "Hightail Folders" },
	{ 876, "Hightail Upload a File" },
	{ 877, "Hightail Rename a File" },
	{ 878, "Hightail Move a File" },
	{ 879, "Hightail Delete a File" },
	{ 880, "Hightail Upgrade an Account" },
	{ 881, "Hightail Account" },
	{ 882, "iCloud Keynote" },
	{ 883, "Box Sign Up" },
	{ 884, "Box Login" },
	{ 885, "Box Upload Files" },
	{ 886, "Box Create Comments" },
	{ 887, "Box Download a File" },
	{ 888, "Box Create a Folder" },
	{ 889, "Box Create a Document" },
	{ 890, "Box Create Bookmark" },
	{ 891, "Box Update File" },
	{ 892, "Box Delete Items" },
	{ 893, "Box Share Item" },
	{ 895, "Box Updates" },
	{ 896, "Box Collaborators" },
	{ 897, "Box Apps" },
	{ 899, "Box File Properties" },
	{ 900, "Box Modify File" },
	{ 901, "Evernote Sign In" },
	{ 902, "Evernote Sign Up" },
	{ 903, "Evernote Notes" },
	{ 904, "Evernote Account" },
	{ 905, "Evernote Share a Note" },
	{ 906, "MediaFire Sign Up" },
	{ 907, "MediaFire Login" },
	{ 908, "MediaFire Upload" },
	{ 909, "MediaFire Download" },
	{ 910, "MediaFire Move" },
	{ 911, "MediaFire Rename" },
	{ 912, "MediaFire Delete" },
	{ 913, "MediaFire Account" },
	{ 914, "MediaFire Search" },
	{ 915, "LastFM Sign Up" },
	{ 916, "LastFM Sign In" },
	{ 917, "LastFM Inbox" },
	{ 918, "LastFM Sent Messages" },
	{ 919, "LastFM Friend Requests" },
	{ 920, "LastFM Compose Message" },
	{ 921, "LastFM Account" },
	{ 922, "LastFM Friends" },
	{ 923, "LastFM Recommended" },
	{ 924, "LastFM Library" },
	{ 925, "LastFM Events" },
	{ 926, "LastFM Subscribe" },
	{ 927, "LastFM Tracks History" },
	{ 928, "LastFM Albums History" },
	{ 929, "LastFM Search" },
	{ 930, "LastFM Listen Radio" },
	{ 933, "LastFM Buy Track or Album" },
	{ 935, "Wikipedia Search" },
	{ 936, "Wikipedia Sign Up and Login" },
	{ 937, "Ask Login" },
	{ 938, "Bebo Shop" },
	{ 940, "Google News" },
	{ 941, "Google Calendar" },
	{ 942, "Google Translate" },
	{ 943, "Google Books" },
	{ 944, "Google Finance" },
	{ 945, "Google Photos" },
	{ 946, "Google Videos" },
	{ 948, "Google Earth" },
	{ 949, "Google SketchUp" },
	{ 950, "Google Picasa" },
	{ 951, "Google Panoramio" },
	{ 952, "Google Blog Search" },
	{ 953, "Google Scholar" },
	{ 954, "Google Trends" },
	{ 955, "Google Alerts" },
	{ 956, "Google Drive" },
	{ 957, "Google Cloud Print" },
	{ 958, "Google Groups" },
	{ 959, "Google Hangouts" },
	{ 960, "Google Blogger" },
	{ 962, "Google Code" },
	{ 963, "Google Create Docs" },
	{ 964, "Google Presentation" },
	{ 965, "Google Spreadsheet" },
	{ 966, "Google Form" },
	{ 967, "Google Drawing" },
	{ 968, "Google Upload" },
	{ 969, "Google Delete a File" },
	{ 970, "Amazon Sign In" },
	{ 971, "Amazon Your Store" },
	{ 972, "Amazon View Cart" },
	{ 973, "Amazon Order History" },
	{ 974, "Amazon Account" },
	{ 975, "Amazon Sell" },
	{ 976, "Amazon Search" },
	{ 977, "Amazon Add Items" },
	{ 978, "Amazon Remove items" },
	{ 979, "Amazon Check Out" },
	{ 980, "Craigslist Login" },
	{ 981, "Craigslist Sign Up" },
	{ 982, "Craigslist Your Postings" },
	{ 983, "Craigslist New Postings" },
	{ 984, "Craigslist Account" },
	{ 985, "Craigslist Accounting" },
	{ 986, "Craigslist Drafts" },
	{ 987, "Craigslist Search" },
	{ 988, "Craigslist Reply" },
	{ 989, "Groupon Login and Sign Up" },
	{ 990, "Groupon Account" },
	{ 991, "Groupon Buy" },
	{ 992, "Rakuten Sign In and Sign Up" },
	{ 993, "Rakuten Sell" },
	{ 994, "Rakuten Search" },
	{ 995, "Rakuten View Your Basket" },
	{ 996, "Rakuten Golf" },
	{ 997, "PChome Search" },
	{ 998, "PChome Login" },
	{ 999, "PChome Online Shopping" },
	{ 1000, "PChome 24 Hour Shopping" },
	{ 1001, "PChome 24 Hour Book Store" },
	{ 1002, "PChome Shop Street" },
	{ 1003, "PChome Liker Buy" },
	{ 1004, "PChome Open Auctions" },
	{ 1005, "PChome Global Shops" },
	{ 1006, "PChome Play" },
	{ 1007, "PChome ATM Transfer" },
	{ 1008, "PChome Large House Purchases" },
	{ 1009, "PChome Cars" },
	{ 1010, "PChome ToGame" },
	{ 1011, "PChome Small Games" },
	{ 1012, "PChome Online Cinema" },
	{ 1013, "PChome Movies" },
	{ 1014, "PChome Pet Faction" },
	{ 1015, "PChome Download Section" },
	{ 1016, "PChome US" },
	{ 1017, "PChome Mail Box" },
	{ 1018, "PChome Skype" },
	{ 1019, "PChome News and Weather" },
	{ 1020, "PChome Sell Apartment" },
	{ 1021, "PChome Stock Market" },
	{ 1022, "PChome kaza" },
	{ 1023, "PChome Albums" },
	{ 1025, "PChome Phonetic" },
	{ 1026, "PChome Forums" },
	{ 1027, "PChome Travel" },
	{ 1028, "PChome Card Case" },
	{ 1029, "PChome Love Health" },
	{ 1030, "PChome Family" },
	{ 1031, "PChome Classifieds" },
	{ 1032, "PChome E-Paper" },
	{ 1033, "PChome Virtual Stocks" },
	{ 1034, "PChome SMS" },
	{ 1035, "PChome Beauty" },
	{ 1036, "PChome Astrology" },
	{ 1037, "PChome Fund" },
	{ 1038, "PChome Free Picks" },
	{ 1039, "PChome IPevo" },
	{ 1040, "PChome Office SMS" },
	{ 1041, "PChome Webhosting Services" },
	{ 1042, "PChome Health" },
	{ 1043, "PChome E-Learning" },
	{ 1044, "PChome Buy a Website" },
	{ 1045, "PChome Webspace" },
	{ 1046, "PChome Prints" },
	{ 1047, "PChome Money" },
	{ 1048, "PChome My Paper" },
	{ 1049, "PChome Member Center" },
	{ 1050, "MySpace Sign In" },
	{ 1051, "MySpace Sign Up" },
	{ 1052, "MySpace Library" },
	{ 1053, "MySpace People" },
	{ 1054, "MySpace Insights" },
	{ 1055, "MySpace Upload" },
	{ 1056, "MySpace Settings" },
	{ 1057, "MySpace Search" },
	{ 1058, "MySpace Post and Share" },
	{ 1059, "MySpace Post Comments" },
	{ 1060, "MySpace Add a Connection" },
	{ 1061, "MySpace Remove a Connection" },
	{ 1062, "MySpace Music" },
	{ 1063, "MySpace Mixes" },
	{ 1064, "MySpace Connections" },
	{ 1065, "MySpace Top Fans" },
	{ 1066, "MySpace Photos" },
	{ 1067, "MySpace Videos" },
	{ 1068, "MySpace Events" },
	{ 1082, "Bebo Videos" },
	{ 1084, "Bebo Music" },
	{ 1097, "Classmates Sign In" },
	{ 1098, "Classmates Sign Up" },
	{ 1099, "Classmates Search" },
	{ 1100, "Classmates Inbox" },
	{ 1101, "Classmates Account" },
	{ 1102, "Odnoklassniki Sign Up" },
	{ 1103, "Odnoklassniki Sign In" },
	{ 1104, "Odnoklassniki Wall Post" },
	{ 1105, "Odnoklassniki Messages" },
	{ 1106, "Odnoklassniki Notifications" },
	{ 1107, "Odnoklassniki Discussions" },
	{ 1108, "Odnoklassniki Music" },
	{ 1109, "Odnoklassniki Videos" },
	{ 1110, "Odnoklassniki Search" },
	{ 1111, "Odnoklassniki Upload Image" },
	{ 1112, "Odnoklassniki Photos" },
	{ 1113, "Odnoklassniki Groups" },
	{ 1114, "Odnoklassniki Games" },
	{ 1115, "Odnoklassniki Account" },
	{ 1116, "Odnoklassniki Forum" },
	{ 1117, "Odnoklassniki Bookmarks" },
	{ 1118, "Odnoklassniki Holidays" },
	{ 1119, "Odnoklassniki Black List" },
	{ 1120, "Odnoklassniki Gifts" },
	{ 1121, "Xing Sign Up" },
	{ 1122, "Xing Login" },
	{ 1123, "Xing Search" },
	{ 1124, "Xing Jobs" },
	{ 1125, "Xing Projects" },
	{ 1126, "Xing Topics" },
	{ 1127, "Xing Groups" },
	{ 1128, "Xing Events" },
	{ 1129, "Xing Companies" },
	{ 1130, "Xing Messages" },
	{ 1131, "Xing New Contacts" },
	{ 1132, "Xing Account" },
	{ 1133, "Xing Downloads" },
	{ 1134, "Twitter Widgets" },
	{ 1135, "Google Plus Widgets" },
	{ 1136, "Yammer Sign Up" },
	{ 1137, "Yammer Login" },
	{ 1138, "Yammer Search" },
	{ 1139, "Yammer Add People" },
	{ 1140, "Yammer People" },
	{ 1141, "Yammer Groups" },
	{ 1142, "Yammer Files" },
	{ 1143, "Yammer Apps" },
	{ 1144, "Yammer Wall Posts" },
	{ 1145, "Yammer Add Doc or Image" },
	{ 1146, "Yammer Post Event" },
	{ 1147, "Yammer Inbox" },
	{ 1148, "Yammer Notifications" },
	{ 1149, "Yammer Like and Unlike" },
	{ 1150, "Yammer Edit Account" },
	{ 1151, "Plurk Sign Up" },
	{ 1152, "Plurk Sign In" },
	{ 1153, "Plurk Mobile" },
	{ 1154, "Plurk Add" },
	{ 1155, "Plurk Search" },
	{ 1156, "Plurk Add Friend" },
	{ 1157, "Plurk Remove Friend" },
	{ 1158, "Plurk Follow and Unfollow" },
	{ 1159, "Plurk Show and Invite" },
	{ 1160, "Plurk Send a Private" },
	{ 1161, "Plurk Account" },
	{ 1162, "Plurk Share a Photo" },
	{ 1163, "Plurk Share a Link" },
	{ 1164, "Plurk Share a YouTube Video" },
	{ 1165, "Plurk Share Webcam Image" },
	{ 1166, "Plurk Mobile Like" },
	{ 1167, "Plurk Mobile Unlike" },
	{ 1168, "Plurk Like and Unlike" },
	{ 1182, "Windows Update" },
	{ 1183, "Netflix Sign Up" },
	{ 1184, "Netflix Login" },
	{ 1185, "Netflix Search" },
	{ 1186, "Netflix Account" },
	{ 1187, "Netflix Watching a Movie" },
	{ 1188, "Hulu Sign Up" },
	{ 1189, "Hulu Login" },
	{ 1190, "Hulu Search" },
	{ 1191, "Hulu Watch" },
	{ 1192, "Hulu Account" },
	{ 1328, "Casino" },
};

size_t holt_fp_nsw_cat_count(void) {
	return sizeof(g_nsw_renderer_cats) / sizeof(g_nsw_renderer_cats[0]);
}

const char *holt_fp_nsw_cat_name(int cat_id) {
	if (cat_id <= 0) return HOLT_NSW_UNCAT_MARKER;
	size_t lo = 0;
	size_t hi = sizeof(g_nsw_renderer_cats) / sizeof(g_nsw_renderer_cats[0]);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		if (g_nsw_renderer_cats[mid].id == cat_id) {
			return g_nsw_renderer_cats[mid].name;
		}
		if (g_nsw_renderer_cats[mid].id < cat_id) {
			lo = mid + 1u;
		} else {
			hi = mid;
		}
	}
	return HOLT_NSW_UNCAT_MARKER;
}

static int nsw_is_safe_host(const char *host) {
	if (!host || !host[0]) return 0;
	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) {
			return 0;
		}
	}
	return 1;
}

static int nsw_hex_val(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static void nsw_percent_decode(const char *src, size_t len, char *out, size_t out_cap) {
	if (!out || out_cap == 0) return;
	size_t oi = 0;
	for (size_t i = 0; i < len && oi + 1u < out_cap; i++) {
		if (src[i] == '%' && i + 2u < len) {
			int hi = nsw_hex_val(src[i + 1u]);
			int lo = nsw_hex_val(src[i + 2u]);
			if (hi >= 0 && lo >= 0) {
				out[oi++] = (char)((hi << 4) | lo);
				i += 2u;
				continue;
			}
		} else if (src[i] == '+') {
			out[oi++] = ' ';
			continue;
		}
		out[oi++] = src[i];
	}
	out[oi] = '\0';
}

/* Base64url encoding keeps '+' and '/' out of the Netsweeper URL path segment. */
int holt_fp_nsw_encode_request(const char *url, const char *group_id,
                               char *out, size_t out_cap) {
	static const char tbl[] =
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	if (!url || !url[0] || !out || out_cap == 0) return -1;
	if (!group_id || !group_id[0]) group_id = HOLT_NSW_DEFAULT_GROUP_ID;

	char raw[512];
	int rn = snprintf(raw, sizeof(raw), "001 %s - - - %s", url, group_id);
	if (rn <= 0 || (size_t)rn >= sizeof(raw)) return -1;

	size_t in_len = (size_t)rn;
	size_t needed = ((in_len + 2u) / 3u) * 4u + 1u;
	if (out_cap < needed) return -1;

	const uint8_t *in = (const uint8_t *)raw;
	size_t o = 0;
	for (size_t i = 0; i < in_len; i += 3u) {
		uint32_t v = ((uint32_t)in[i]) << 16;
		if (i + 1u < in_len) v |= ((uint32_t)in[i + 1u]) << 8;
		if (i + 2u < in_len) v |= (uint32_t)in[i + 2u];
		out[o++] = tbl[(v >> 18) & 0x3Fu];
		out[o++] = tbl[(v >> 12) & 0x3Fu];
		out[o++] = (i + 1u < in_len) ? tbl[(v >> 6) & 0x3Fu] : '=';
		out[o++] = (i + 2u < in_len) ? tbl[v & 0x3Fu] : '=';
	}
	out[o] = '\0';
	return 0;
}

static void nsw_parse_cat_list(const char *val, size_t len, holt_fp_nsw_deny_info *info) {
	size_t i = 0;
	while (i < len && info->cat_count < HOLT_NSW_MAX_CATS) {
		while (i < len && (val[i] == ',' || val[i] == ' ')) i++;
		if (i >= len) break;
		int acc = 0;
		int digits = 0;
		while (i < len && isdigit((unsigned char)val[i])) {
			if (acc < 100000) {
				acc = acc * 10 + (val[i] - '0');
			}
			digits++;
			i++;
		}
		if (digits > 0 && acc > 0) {
			info->cat_ids[info->cat_count++] = acc;
		}
		while (i < len && val[i] != ',') i++;
	}
}

int holt_fp_nsw_parse_deny_url(const char *url, size_t len,
                               holt_fp_nsw_deny_info *info) {
	if (!url || len == 0 || !info) return -1;
	memset(info, 0, sizeof(*info));

	/* Stop at the first ASCII whitespace because HTTP 200 RUS responses append
	 * a space-delimited base64 token and flags after the deny URL. */
	size_t ulen = 0;
	while (ulen < len && !isspace((unsigned char)url[ulen])) ulen++;

	/* Locate the query string. Also support legacy synthetic "BLOCK &cat=23"
	 * strings where '&' appears after whitespace without a '?' separator. */
	const char *q = NULL;
	size_t qlen = 0;
	for (size_t i = 0; i < ulen; i++) {
		if (url[i] == '?') {
			q = url + i + 1u;
			qlen = ulen - (i + 1u);
			break;
		}
	}
	if (!q) {
		for (size_t i = 0; i < len; i++) {
			if (url[i] == '&' || url[i] == '?') {
				q = url + i + 1u;
				size_t rem = len - (i + 1u);
				size_t end = 0;
				while (end < rem && !isspace((unsigned char)q[end])) end++;
				qlen = end;
				break;
			}
		}
	}
	if (!q || qlen == 0) return -1;

	size_t pos = 0;
	while (pos < qlen) {
		size_t amp = pos;
		while (amp < qlen && q[amp] != '&') amp++;
		size_t plen = amp - pos;
		const char *pair = q + pos;

		size_t eq = 0;
		while (eq < plen && pair[eq] != '=') eq++;
		if (eq < plen) {
			const char *k = pair;
			size_t klen = eq;
			const char *v = pair + eq + 1u;
			size_t vlen = plen - eq - 1u;

			if (klen == 3u && memcmp(k, "cat", 3u) == 0) {
				nsw_parse_cat_list(v, vlen, info);
			} else if (klen == 9u && memcmp(k, "groupname", 9u) == 0) {
				nsw_percent_decode(v, vlen, info->groupname, sizeof(info->groupname));
			} else if (klen == 10u && memcmp(k, "policyname", 10u) == 0) {
				nsw_percent_decode(v, vlen, info->policyname, sizeof(info->policyname));
			} else if (klen == 4u && memcmp(k, "dpid", 4u) == 0) {
				nsw_percent_decode(v, vlen, info->dpid, sizeof(info->dpid));
			} else if (klen == 8u && memcmp(k, "dpruleid", 8u) == 0) {
				nsw_percent_decode(v, vlen, info->dpruleid, sizeof(info->dpruleid));
			}
		}
		pos = (amp < qlen) ? (amp + 1u) : qlen;
	}

	if (info->cat_count > 0 || info->dpid[0] != '\0' || info->dpruleid[0] != '\0') {
		return 0;
	}
	return -1;
}

static void nsw_format_block_category(const holt_fp_nsw_deny_info *info,
                                      char *out, size_t out_cap) {
	if (!out || out_cap == 0) return;
	out[0] = '\0';
	size_t used = 0;

	if (info->cat_count > 0) {
		for (size_t i = 0; i < info->cat_count; i++) {
			const char *name = holt_fp_nsw_cat_name(info->cat_ids[i]);
			int n = snprintf(out + used, out_cap - used, "%s%s",
			                 (i > 0) ? ", " : "", name);
			if (n <= 0 || (size_t)n >= out_cap - used) {
				used = out_cap - 1u;
				break;
			}
			used += (size_t)n;
		}
	} else {
		int n = snprintf(out, out_cap, "Blocked");
		if (n > 0 && (size_t)n < out_cap) used = (size_t)n;
	}

	const char *pol = info->policyname[0] ? info->policyname
	                                      : (info->groupname[0] ? info->groupname : NULL);
	if (pol && used + 4u < out_cap) {
		(void)snprintf(out + used, out_cap - used, " [%s]", pol);
	}
}

int holt_fp_nsw_parse_response(const char *location, const char *body,
                               size_t body_len, holt_filter_result *out,
                               holt_fp_nsw_deny_info *info_out) {
	if (!out) return -1;

	holt_fp_nsw_deny_info info;
	memset(&info, 0, sizeof(info));

	/* Prefer explicit HTTP Location header when a node answers with 3xx. */
	if (location && location[0]) {
		if (holt_fp_nsw_parse_deny_url(location, strlen(location), &info) == 0) {
			out->verdict = HOLT_VERDICT_BLOCK;
			nsw_format_block_category(&info, out->category, sizeof(out->category));
			if (info_out) *info_out = info;
			return 0;
		}
	}

	if (body && body_len > 0) {
		/* Live Netsweeper RUS nodes reply HTTP 200 with "ALLOW <token> - 1\r\n"
		 * when a URL is permitted. Require a boundary after "ALLOW". */
		if (body_len >= 5u && memcmp(body, "ALLOW", 5u) == 0 &&
		    (body_len == 5u || isspace((unsigned char)body[5]))) {
			out->verdict = HOLT_VERDICT_ALLOW;
			snprintf(out->category, sizeof(out->category), "Allowed");
			if (info_out) memset(info_out, 0, sizeof(*info_out));
			return 0;
		}

		/* Live Netsweeper RUS nodes also reply HTTP 200 with the deny redirect
		 * URL as the first whitespace-delimited token of the plain-text body. */
		if (holt_fp_nsw_parse_deny_url(body, body_len, &info) == 0) {
			out->verdict = HOLT_VERDICT_BLOCK;
			nsw_format_block_category(&info, out->category, sizeof(out->category));
			if (info_out) *info_out = info;
			return 0;
		}
	}

	/* Missing or unrecognizable verdict marker must never produce a false BLOCK. */
	out->verdict = HOLT_VERDICT_ERROR;
	snprintf(out->category, sizeof(out->category),
	         "Probe error: Netsweeper verdict marker missing");
	if (info_out) memset(info_out, 0, sizeof(*info_out));
	return -1;
}

size_t holt_fp_nsw_default_tenants(const holt_fp_nsw_tenant **out_list) {
	if (out_list) *out_list = g_nsw_tenants;
	return sizeof(g_nsw_tenants) / sizeof(g_nsw_tenants[0]);
}

size_t holt_fp_nsw_resolve_nodes(const char *env_val, char hosts_out[][128],
                                 size_t max_hosts) {
	if (!hosts_out || max_hosts == 0) return 0;

	size_t count = 0;
	if (env_val && env_val[0]) {
		const char *p = env_val;
		while (*p && count < max_hosts) {
			while (*p == ',' || isspace((unsigned char)*p)) p++;
			if (!*p) break;
			const char *start = p;
			while (*p && *p != ',') p++;
			const char *end = p;
			while (end > start && isspace((unsigned char)end[-1])) end--;
			size_t len = (size_t)(end - start);
			if (len > 0 && len < 128u) {
				char cand[128];
				memcpy(cand, start, len);
				cand[len] = '\0';
				if (nsw_is_safe_host(cand)) {
					memcpy(hosts_out[count], cand, len + 1u);
					count++;
				}
			}
			if (*p == ',') p++;
		}
		if (count > 0) return count;
	}

	size_t def_n = sizeof(g_nsw_tenants) / sizeof(g_nsw_tenants[0]);
	for (size_t i = 0; i < def_n && count < max_hosts; i++) {
		snprintf(hosts_out[count], 128u, "%s", g_nsw_tenants[i].host);
		count++;
	}
	return count;
}

int holt_fp_nsw_host_needs_insecure_tls(const char *host) {
	if (!host || !host[0]) return 0;
	/* Strip optional scheme and trailing port/path so exact host matching
	 * cannot confuse strict hosts with insecure hosts (e.g. ukcloud8 vs ukcloud8e). */
	const char *h = host;
	if (strncmp(h, "https://", 8u) == 0) {
		h += 8u;
	} else if (strncmp(h, "http://", 7u) == 0) {
		h += 7u;
	}
	size_t hlen = 0;
	while (h[hlen] && h[hlen] != ':' && h[hlen] != '/') hlen++;
	if (hlen == 0) return 0;

	size_t def_n = sizeof(g_nsw_tenants) / sizeof(g_nsw_tenants[0]);
	for (size_t i = 0; i < def_n; i++) {
		if (g_nsw_tenants[i].insecure_tls &&
		    strlen(g_nsw_tenants[i].host) == hlen &&
		    memcmp(h, g_nsw_tenants[i].host, hlen) == 0) {
			return 1;
		}
	}
	return 0;
}

#ifdef HOLT_HAVE_CURL

typedef struct nsw_resp_buf {
	char *data;
	size_t len;
	size_t cap;
} nsw_resp_buf;

typedef struct nsw_hdr_buf {
	char location[1024];
} nsw_hdr_buf;

static size_t nsw_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
	nsw_resp_buf *rb = (nsw_resp_buf *)userdata;
	size_t total = size * nmemb;
	size_t avail = (rb->len < rb->cap - 1u) ? (rb->cap - 1u - rb->len) : 0u;
	size_t copy = total < avail ? total : avail;
	if (copy > 0) {
		memcpy(rb->data + rb->len, ptr, copy);
		rb->len += copy;
		rb->data[rb->len] = '\0';
	}
	return total;
}

static int nsw_ci_prefix(const char *s, size_t len, const char *lit) {
	size_t n = strlen(lit);
	if (len < n) return 0;
	for (size_t i = 0; i < n; i++) {
		if (tolower((unsigned char)s[i]) != tolower((unsigned char)lit[i])) return 0;
	}
	return 1;
}

static size_t nsw_header_cb(char *buffer, size_t size, size_t nitems, void *userdata) {
	nsw_hdr_buf *hb = (nsw_hdr_buf *)userdata;
	size_t total = size * nitems;
	if (nsw_ci_prefix(buffer, total, "location:")) {
		size_t p = 9u;
		while (p < total && (buffer[p] == ' ' || buffer[p] == '\t')) p++;
		size_t end = total;
		while (end > p && (buffer[end - 1u] == '\r' || buffer[end - 1u] == '\n' ||
		                   buffer[end - 1u] == ' ' || buffer[end - 1u] == '\t')) {
			end--;
		}
		size_t vlen = end - p;
		if (vlen >= sizeof(hb->location)) vlen = sizeof(hb->location) - 1u;
		memcpy(hb->location, buffer + p, vlen);
		hb->location[vlen] = '\0';
	}
	return total;
}

int holt_fp_nsw_check_node(const char *node_url_or_host, const char *group_id,
                           int insecure_tls, const char *host,
                           holt_filter_result *out,
                           holt_fp_nsw_deny_info *info_out) {
	if (!node_url_or_host || !node_url_or_host[0] || !host || !out || !nsw_is_safe_host(host)) {
		return -1;
	}

	char target_url[512];
	int tn = snprintf(target_url, sizeof(target_url), "https://%s", host);
	if (tn <= 0 || (size_t)tn >= sizeof(target_url)) return -1;

	char b64_payload[768];
	if (holt_fp_nsw_encode_request(target_url, group_id,
	                               b64_payload, sizeof(b64_payload)) != 0) {
		return -1;
	}

	char req_url[1536];
	int rn;
	if (strncmp(node_url_or_host, "http://", 7u) == 0 ||
	    strncmp(node_url_or_host, "https://", 8u) == 0) {
		size_t nlen = strlen(node_url_or_host);
		const char *sep = (nlen > 0 && node_url_or_host[nlen - 1u] == '/') ? "" : "/";
		rn = snprintf(req_url, sizeof(req_url), "%s%s%s",
		              node_url_or_host, sep, b64_payload);
	} else {
		if (!nsw_is_safe_host(node_url_or_host)) {
			out->verdict = HOLT_VERDICT_ERROR;
			snprintf(out->category, sizeof(out->category),
			         "Probe error: invalid Netsweeper node host");
			return -1;
		}
		rn = snprintf(req_url, sizeof(req_url), "https://%s:%u/%s",
		              node_url_or_host, (unsigned)HOLT_NSW_DEFAULT_PORT, b64_payload);
	}
	if (rn <= 0 || (size_t)rn >= sizeof(req_url)) return -1;

	char body[HOLT_NSW_RESP_CAP];
	body[0] = '\0';
	nsw_resp_buf rb = { .data = body, .len = 0, .cap = sizeof(body) };
	nsw_hdr_buf hb;
	memset(&hb, 0, sizeof(hb));

	CURL *curl = curl_easy_init();
	if (!curl) return -1;

	struct curl_slist *headers = NULL;
	headers = curl_slist_append(headers, "Accept: text/plain");

	curl_easy_setopt(curl, CURLOPT_URL, req_url);
	curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, NSW_USER_AGENT);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, nsw_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
	curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, nsw_header_cb);
	curl_easy_setopt(curl, CURLOPT_HEADERDATA, &hb);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, NSW_CONNECT_TIMEOUT_MS);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, NSW_HTTP_TIMEOUT_MS);

	/* Per-host TLS bypass only for documented nodes with self-signed or
	 * incomplete-chain certificates; never disable verification globally. */
	if (insecure_tls || holt_fp_nsw_host_needs_insecure_tls(node_url_or_host)) {
		curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
		curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
	}

	CURLcode rc = curl_easy_perform(curl);
	long status = 0;
	if (rc == CURLE_OK) {
		curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	}

	curl_slist_free_all(headers);
	curl_easy_cleanup(curl);

	if (rc != CURLE_OK || (status < 200 || status >= 400)) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: LanSchool HTTP failure");
		return -1;
	}

	return holt_fp_nsw_parse_response(hb.location[0] ? hb.location : NULL,
	                                  rb.data, rb.len, out, info_out);
}

#else

int holt_fp_nsw_check_node(const char *node_url_or_host, const char *group_id,
                           int insecure_tls, const char *host,
                           holt_filter_result *out,
                           holt_fp_nsw_deny_info *info_out) {
	(void)node_url_or_host;
	(void)group_id;
	(void)insecure_tls;
	(void)host;
	if (info_out) memset(info_out, 0, sizeof(*info_out));
	if (out) {
		out->verdict = HOLT_VERDICT_ERROR;
		snprintf(out->category, sizeof(out->category),
		         "Probe error: LanSchool requires libcurl");
	}
	return -1;
}

#endif /* HOLT_HAVE_CURL */

static int nsw_tenant_probe_check_idx(size_t idx, const char *host,
                                      holt_filter_result *out) {
	size_t n = sizeof(g_nsw_tenants) / sizeof(g_nsw_tenants[0]);
	if (idx >= n || !host || !out) return -1;

	const char *group_id = holt_cred_get("HOLT_LANSCHOOL_GROUP_ID");
	if (!group_id || !group_id[0]) group_id = HOLT_NSW_DEFAULT_GROUP_ID;

	const holt_fp_nsw_tenant *t = &g_nsw_tenants[idx];
	return holt_fp_nsw_check_node(t->host, group_id, t->insecure_tls, host, out, NULL);
}

#define DEFINE_NSW_TENANT_CB(fn_name, idx_val)                                                     \
	static int fn_name(void *ud, const holt_filter_vendor_info *vendor,                            \
	                   const char *canonical_url, const char *host,                                \
	                   holt_filter_result *out) {                                                  \
		(void)ud;                                                                                  \
		(void)vendor;                                                                              \
		(void)canonical_url;                                                                       \
		return nsw_tenant_probe_check_idx((idx_val), host, out);                                   \
	}

DEFINE_NSW_TENANT_CB(nsw_probe_b, 1u)
DEFINE_NSW_TENANT_CB(nsw_probe_c, 2u)
DEFINE_NSW_TENANT_CB(nsw_probe_d, 3u)
DEFINE_NSW_TENANT_CB(nsw_probe_e, 4u)
DEFINE_NSW_TENANT_CB(nsw_probe_f, 5u)
DEFINE_NSW_TENANT_CB(nsw_probe_g, 6u)
DEFINE_NSW_TENANT_CB(nsw_probe_h, 7u)
DEFINE_NSW_TENANT_CB(nsw_probe_i, 8u)
DEFINE_NSW_TENANT_CB(nsw_probe_j, 9u)
DEFINE_NSW_TENANT_CB(nsw_probe_k, 10u)
DEFINE_NSW_TENANT_CB(nsw_probe_l, 11u)
DEFINE_NSW_TENANT_CB(nsw_probe_m, 12u)
DEFINE_NSW_TENANT_CB(nsw_probe_n, 13u)
DEFINE_NSW_TENANT_CB(nsw_probe_o, 14u)
DEFINE_NSW_TENANT_CB(nsw_probe_p, 15u)
DEFINE_NSW_TENANT_CB(nsw_probe_q, 16u)

int holt_fp_nsw_register_secondtenants(void) {
#ifdef HOLT_HAVE_CURL
	static const holt_fp_secondtenant_entry entries[] = {
		{ "lanschool_b", "lanschool", "LanSchool (wavenetcloud)",    { "lanschool-nsw-b", "none", nsw_probe_b, NULL } },
		{ "lanschool_c", "lanschool", "LanSchool (crstcloud)",       { "lanschool-nsw-c", "none", nsw_probe_c, NULL } },
		{ "lanschool_d", "lanschool", "LanSchool (eucloud)",         { "lanschool-nsw-d", "none", nsw_probe_d, NULL } },
		{ "lanschool_e", "lanschool", "LanSchool (lancashirecloud)", { "lanschool-nsw-e", "none", nsw_probe_e, NULL } },
		{ "lanschool_f", "lanschool", "LanSchool (ukcloud8)",        { "lanschool-nsw-f", "none", nsw_probe_f, NULL } },
		{ "lanschool_g", "lanschool", "LanSchool (usacloud8)",       { "lanschool-nsw-g", "none", nsw_probe_g, NULL } },
		{ "lanschool_h", "lanschool", "LanSchool (wiscnetcloud)",    { "lanschool-nsw-h", "none", nsw_probe_h, NULL } },
		{ "lanschool_i", "lanschool", "LanSchool (ukcloud)",         { "lanschool-nsw-i", "none", nsw_probe_i, NULL } },
		{ "lanschool_j", "lanschool", "LanSchool (usacloud)",        { "lanschool-nsw-j", "none", nsw_probe_j, NULL } },
		{ "lanschool_k", "lanschool", "LanSchool (cloud)",           { "lanschool-nsw-k", "none", nsw_probe_k, NULL } },
		{ "lanschool_l", "lanschool", "LanSchool (qaz80)",           { "lanschool-nsw-l", "none", nsw_probe_l, NULL } },
		{ "lanschool_m", "lanschool", "LanSchool (qaz76)",           { "lanschool-nsw-m", "none", nsw_probe_m, NULL } },
		{ "lanschool_n", "lanschool", "LanSchool (qaz77)",           { "lanschool-nsw-n", "none", nsw_probe_n, NULL } },
		{ "lanschool_o", "lanschool", "LanSchool (qaz78)",           { "lanschool-nsw-o", "none", nsw_probe_o, NULL } },
		{ "lanschool_p", "lanschool", "LanSchool (strata8)",         { "lanschool-nsw-p", "none", nsw_probe_p, NULL } },
		{ "lanschool_q", "lanschool", "LanSchool (ukcloud8e)",       { "lanschool-nsw-q", "none", nsw_probe_q, NULL } },
	};
	int registered = 0;
	for (size_t i = 0; i < sizeof(entries) / sizeof(entries[0]); i++) {
		if (holt_fp_secondtenant_register(&entries[i]) == 0) {
			registered++;
		}
	}
	return registered;
#else
	return 0;
#endif
}
