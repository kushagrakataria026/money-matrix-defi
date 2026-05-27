// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
/**
 * @title  credentialsystem
 * @notice On-chain, non-transferable credential registry with trust scoring.
 *
 *          ---------key design decisions-------------
 *Non-transferable  → credentials are bound to the issued address forever
 *                     no transfer function exists anywhere in the contract
 *
 *Duplicate policy  → same title + higher level = upgrade allowed
 *                     same title + same or lower level = reverted
 *                     old entry preserved on-chain for full audit history

 *trust score formula used:- Σ(level²) + floor(activeCount / 3)
 *it reward both level and count of credential
 */

 contract CommunityCredentials {

    //                ----------ADMIN--------------
    // Immutable: set once at deployment, impossible to change.
    address public immutable admin;

    // this is the structure how credential is stored in system
    struct Credential {
        string  title;
        uint8   level;          // 1 = Basic | 2 = Intermediate | 3 = Advanced
        uint256 issuedAt;       // original issue timestamp, it will never change
        bool    upgraded;     // true = upgraded by a higher level entry
    }

    //                --------------STORAGE---------------------
    /* NON-TRANSFERABILITY ENFORCEMENT:
     * Credentials are stored as structs inside a mapping keyed by the recipient's address. There is NO transfer function, NO approval,
     * and NO mechanism to move credentials between addresses.
     *
     * Only the admin can write here
     * The admin can only APPEND new entries or UPGRADE old ones. Neither action moves a credential to a different address.
     *
     * Why it matters: trust scores must reflect who you actually ARE.
     * If credentials were transferable, members could buy or borrow
     * high trust scores, completely defeating the reputation system.
     */
     //this stores every credential for every address in an array
    mapping(address => Credential[]) private _credentials;

    /*
     * below snippet Tracks the INDEX of each (address, title) pair in the credentials
     * array. This avoids looping through the entire array to find a
     * credential by title — O(1) lookup instead of O(n).
     *
     * Value is stored as index+1 so that 0 means "not found".
     * (Because default mapping value is 0, we can't distinguish
     *  "index 0 exists" from "not found" without this +1 trick.)
     */
    mapping(address => mapping(string => uint256)) private _credentialIndex;

      //           --------------EVENTS---------------
      //whenever a credential is issued by admin this code saves this receipt into blockchain
    event CredentialIssued(
        address indexed recipient,
        string          title,
        uint8           level,
        uint256         issuedAt
    );

    //whenever a credential is upgraded by admin this code saves this receipt into blockchain
    event CredentialUpgraded(
        address indexed recipient,      //here indexed is used because by this we can directly get the credential of particular address
        string          title,          //without seaching all the credentials 
        uint8           oldLevel,
        uint8           newLevel,
        uint256         upgradedAt
    );
    
    //             ---------------ACCESS CONTROL-------------------
    modifier onlyAdmin() {
        require(msg.sender == admin, "Not admin");
        _;
    }
    
    //          ------------CONSTRUCTOR-------------
    constructor() {
        // Deployer becomes permanent admin.
        // immutable = baked into bytecode, cheaper to read, impossible to change.
        admin = msg.sender;
    }

    //function to insert credential into system
     function issueCredential(
        address         recipient,
        string calldata title,
        uint8           level
    ) external onlyAdmin {

        require(recipient != address(0), "Zero address not allowed");
        require(level >= 1 && level <= 3, "Level must be 1, 2, or 3");
        require(bytes(title).length > 0,  "Title cannot be empty");

        uint256 storedIndex = _credentialIndex[recipient][title];

        if (storedIndex != 0) {
            //               --------- if duplicate credential issued --------------

            // storedIndex is index+1, so actual array index is storedIndex-1
            uint256 actualIndex = storedIndex - 1;
            Credential storage existing = _credentials[recipient][actualIndex];

            /*
            *if a duplicate entry is pushed in system with same title and address then following upgrade happens:-
             * UPGRADE RULES:
             * Same level  :- revert. Nothing changes. Pointless operation.
             * Lower level :- revert. Never downgrade an achievement.
             *               Would corrupt trust scores and break member trust.
             * Higher level :- upgrade. Mark old deprecated, push new entry.
             *
             *i chose to introduce this system because this system allow admin to upgrade any member level in the contract
             *if we just revert the duplicate credential with higher level the member got loss of trust score which is unfair
             * and by this old or low level credential history was also preserved and and it also dosen't counted in trust score 
             */
            require(
                level != existing.level,
                "Credential at this level already exists"
            );
            require(
                level > existing.level,
                "Cannot downgrade a credential to a lower level"
            );

            uint8 oldLevel = existing.level;

            // Mark old entry as upgraded — history preserved, not deleted
            existing.upgraded = true;

            // Push new upgraded entry
            _credentials[recipient].push(Credential({
                title:      title,
                level:      level,
                issuedAt:   block.timestamp,
                upgraded: false
            }));

            // Update index to point to new entry
            _credentialIndex[recipient][title] = _credentials[recipient].length;

            // it is used to actually run the event statement credentialUpgraded
            emit CredentialUpgraded(
                recipient,
                title,
                oldLevel,
                level,
                block.timestamp
            );

        } else {
            //           --------------- Brand new credential is issued ----------------

            _credentials[recipient].push(Credential({
                title:      title,
                level:      level,
                issuedAt:   block.timestamp,
                upgraded: false
            }));

            // Store index+1 so 0 remains the "not found" sentinel
            _credentialIndex[recipient][title] = _credentials[recipient].length;

            // it is used to actually run the event statement credentialIssued
             emit CredentialIssued(recipient, title, level, block.timestamp);
        }
    }

    // ── Public: read all credentials (including upgraded) ────────────────
    /*
     * Returns the FULL history including upgarded entries.
     * upgraded entries have upgraded=true so callers can filter them.
     * Full transparency — anyone can audit the complete credential history
     * of any address, including what was upgraded and when.
     */
    function getCredentials(address member)
        external
        view
        returns (Credential[] memory)
    {
        return _credentials[member];
    }

    //               -----------Public: read only active credentials--------------
    function getActiveCredentials(address member)
        external
        view
        returns (Credential[] memory)
    {
        Credential[] storage all = _credentials[member];
        uint256 activeCount = 0;

        // Count active first so we can allocate correctly
        for (uint256 i = 0; i < all.length; i++) {
            if (!all[i].upgraded) activeCount++;
        }

        Credential[] memory active = new Credential[](activeCount);
        uint256 j = 0;
        for (uint256 i = 0; i < all.length; i++) {
            if (!all[i].upgraded) {
                active[j] = all[i];
                j++;
            }
        }

        return active;
    }

    //              ------------TRUST SCORE-----------------

     /*
     * TRUST SCORE FORMULA:
     *
     *   trustScore = Σ(level²) + floor(activeCount / 3)
     *
     * only credential which have upgraded == false get counted
     *
     * Part 1 — Quadratic level reward (level²):
     *   Basic (1)        →  1 point
     *   Intermediate (2) →  4 points
     *   Advanced (3)     →  9 points
     *   Squaring rewards depth exponentially. One Advanced credential
     *   (9 pts) beats three Basic ones combined (3 pts). Hard work
     *   should matter more than collecting easy points(quality>quantity)
     *
     * Part 2 — Breadth bonus (activeCount / 3):
     *   +1 for every 3 active credentials regardless of level.
     *   Rewards consistent participation without letting it dominate the increase in score through level.
     *
     *by this formula a member get rewarded for higher level as well as the number of credential a member have 
     *
     * Example after upgrade:
     *   Member: ["BlockBase" upgraded to Adv, "Security" Adv]
     *   Active credentials: [BlockBase-3, Security-3]
     *   Score = (9 + 9) + floor(2/3) = 18 + 0 = 18
     *
     *  "upgraded = true" "BlockBase-2" does NOT count — upgrade already
     *   gave the member the higher score they earned.
     */

     function trustScore(address member) public view returns (uint256) {
        Credential[] storage creds = _credentials[member];
        uint256 score       = 0;
        uint256 activeCount = 0;

        for (uint256 i = 0; i < creds.length; i++) {
            // Skip upgraded entries — they are old versions
            if (creds[i].upgraded) continue;

            uint256 lvl  = creds[i].level;
            score       += lvl * lvl;
            activeCount++;
        }

        // Breadth bonus: +1 per every 3 active credentials
        score += activeCount / 3;

        return score;
    }

    //       ----------GATED FUNCTION-----------
    uint256 public constant ACCESS_THRESHOLD = 10;

    /*
     * Returns true only if the caller's trust score meets the threshold.
     * Reverts with an informative message showing their actual score
     * so they know exactly how far they are from access.
     */
    function accessGranted() external view returns (bool) {
        uint256 score = trustScore(msg.sender);
        require(
            score >= ACCESS_THRESHOLD,
            string(abi.encodePacked(
                "Access denied: trust score ",
                _toString(score),
                " is below threshold of 10"
            ))
        );
        return true;
    }

    //          --------ERROR MSG----------------
    // Converts a uint256 to its string representation for error messages.
    // Needed because Solidity cannot merge numbers and strings directly.
    function _toString(uint256 value) internal pure returns (string memory) {
        if (value == 0) return "0";
        uint256 temp   = value;
        uint256 digits;
        while (temp != 0) { digits++; temp /= 10; }
        bytes memory buffer = new bytes(digits);
        while (value != 0) {
            digits--;
            buffer[digits] = bytes1(uint8(48 + uint256(value % 10)));
            value /= 10;
        }
        return string(buffer);
    }
}
