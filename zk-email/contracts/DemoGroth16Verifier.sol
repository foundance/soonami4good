// SPDX-License-Identifier: GPL-3.0
// =============================================================================
// DEMO / TESTNET ONLY - NOT A TRUSTED SETUP - NOT FOR PRODUCTION OR MAINNET
// Single-contributor DevSetup rehearsal verifier from E:\zk-circuit-ceremony.
// Toxic waste was not destroyed. Do not treat proofs as election-grade.
// Source fixture: zk-email/test/fixtures/DevSetupGroth16Verifier.sol
// =============================================================================

pragma solidity >=0.7.0 <0.9.0;

contract DemoGroth16Verifier {
    // Scalar field size
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Base field size
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // Verification Key data
    uint256 constant alphax  = 16428432848801857252194528405604668803277877773566238944394625302971855135431;
    uint256 constant alphay  = 16846502678714586896801519656441059708016666274385668027902869494772365009666;
    uint256 constant betax1  = 3182164110458002340215786955198810119980427837186618912744689678939861918171;
    uint256 constant betax2  = 16348171800823588416173124589066524623406261996681292662100840445103873053252;
    uint256 constant betay1  = 4920802715848186258981584729175884379674325733638798907835771393452862684714;
    uint256 constant betay2  = 19687132236965066906216944365591810874384658708175106803089633851114028275753;
    uint256 constant gammax1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant gammax2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant gammay1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant gammay2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;
    uint256 constant deltax1 = 13749048067914679042949931813688544956248280012790586438874013202686644957074;
    uint256 constant deltax2 = 18228012007656898419863107219784461998175927400740389683923405052104756367378;
    uint256 constant deltay1 = 18046305666393541636500926915267890987458670486345474154566472152610965165032;
    uint256 constant deltay2 = 5308354582265579647642170941211805412703012232759336932076494407044628886159;

    
    uint256 constant IC0x = 13458446389243637300356521020047368781330545567179268006618482922737290356982;
    uint256 constant IC0y = 2993055413875454222192024122925575196217964718614445397377790664397518513232;
    
    uint256 constant IC1x = 17424491969354547734316508570124978370253079902398054999153545661582003365170;
    uint256 constant IC1y = 13848425360226250221066328622250275962368886320914246381164679719986650779801;
    
    uint256 constant IC2x = 16510642104569250871942065009157750157571275298221509836388961085374013090686;
    uint256 constant IC2y = 6951504454682477947636560152473998708240879841371944297677838767005066978581;
    
    uint256 constant IC3x = 5718195422868553235884564527027383877877009528452930168605014420936447256015;
    uint256 constant IC3y = 7843495348893966649446510202551003252667843010228096168445763073565655926110;
    
    uint256 constant IC4x = 3204790081244551742370419282143504112678628672970328846385582283626697214445;
    uint256 constant IC4y = 10298873194600605529146275039524815458702459301473330709082090149496423219521;
    
    uint256 constant IC5x = 19998216197874744289749696068150030378648560195844460101445456036240826116489;
    uint256 constant IC5y = 6664792926608820362890059112097398121730609388317794437873950601168766058962;
    
    uint256 constant IC6x = 19650583605226007474577561295262983919857472542780416383633658075626575023708;
    uint256 constant IC6y = 9226329824872815682285165508451636140553561915132921308699718719957725277423;
    
    uint256 constant IC7x = 13897712226952702751976551591456045422581827179708335816758534274375375988880;
    uint256 constant IC7y = 7459077057913142004979607469037560058558443724689818593847821801221951989407;
    
    uint256 constant IC8x = 15040244061444629032377810314092680872113710317878095263616185212064407329583;
    uint256 constant IC8y = 20682838818982787391267384000997181055525016479660454480341153962638217662736;
    
    uint256 constant IC9x = 15875800621018375238440680259198482020506253676394931088232591616667779028850;
    uint256 constant IC9y = 9525648521216432594140043542222306921151293722320729823741220144373426313025;
    
    uint256 constant IC10x = 11005711496420112020061867890784911946788126390553263098158571943256871690079;
    uint256 constant IC10y = 4944108917629517592691626931335042565993229091884897314807157400460941126163;
    
    uint256 constant IC11x = 21264433680258760135693847137916442929589688159118248049801931884325825997134;
    uint256 constant IC11y = 773782113556281893925405760732650783503607609602366738027993586270212657116;
    
    uint256 constant IC12x = 7574578712818319285707295308949727169048281659925125973885967994518344597128;
    uint256 constant IC12y = 6468156127476325798308309294710947160063994508484372265556213879585795006597;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[12] calldata _pubSignals) public view returns (bool) {
        assembly {
            function checkField(v) {
                if iszero(lt(v, r)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }
            
            // G1 function to multiply a G1 value(x,y) to value in an address
            function g1_mulAccC(pR, x, y, s) {
                let success
                let mIn := mload(0x40)
                mstore(mIn, x)
                mstore(add(mIn, 32), y)
                mstore(add(mIn, 64), s)

                success := staticcall(sub(gas(), 2000), 7, mIn, 96, mIn, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }

                mstore(add(mIn, 64), mload(pR))
                mstore(add(mIn, 96), mload(add(pR, 32)))

                success := staticcall(sub(gas(), 2000), 6, mIn, 128, pR, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            function checkPairing(pA, pB, pC, pubSignals, pMem) -> isOk {
                let _pPairing := add(pMem, pPairing)
                let _pVk := add(pMem, pVk)

                mstore(_pVk, IC0x)
                mstore(add(_pVk, 32), IC0y)

                // Compute the linear combination vk_x
                
                g1_mulAccC(_pVk, IC1x, IC1y, calldataload(add(pubSignals, 0)))
                
                g1_mulAccC(_pVk, IC2x, IC2y, calldataload(add(pubSignals, 32)))
                
                g1_mulAccC(_pVk, IC3x, IC3y, calldataload(add(pubSignals, 64)))
                
                g1_mulAccC(_pVk, IC4x, IC4y, calldataload(add(pubSignals, 96)))
                
                g1_mulAccC(_pVk, IC5x, IC5y, calldataload(add(pubSignals, 128)))
                
                g1_mulAccC(_pVk, IC6x, IC6y, calldataload(add(pubSignals, 160)))
                
                g1_mulAccC(_pVk, IC7x, IC7y, calldataload(add(pubSignals, 192)))
                
                g1_mulAccC(_pVk, IC8x, IC8y, calldataload(add(pubSignals, 224)))
                
                g1_mulAccC(_pVk, IC9x, IC9y, calldataload(add(pubSignals, 256)))
                
                g1_mulAccC(_pVk, IC10x, IC10y, calldataload(add(pubSignals, 288)))
                
                g1_mulAccC(_pVk, IC11x, IC11y, calldataload(add(pubSignals, 320)))
                
                g1_mulAccC(_pVk, IC12x, IC12y, calldataload(add(pubSignals, 352)))
                

                // -A
                mstore(_pPairing, calldataload(pA))
                mstore(add(_pPairing, 32), mod(sub(q, calldataload(add(pA, 32))), q))

                // B
                mstore(add(_pPairing, 64), calldataload(pB))
                mstore(add(_pPairing, 96), calldataload(add(pB, 32)))
                mstore(add(_pPairing, 128), calldataload(add(pB, 64)))
                mstore(add(_pPairing, 160), calldataload(add(pB, 96)))

                // alpha1
                mstore(add(_pPairing, 192), alphax)
                mstore(add(_pPairing, 224), alphay)

                // beta2
                mstore(add(_pPairing, 256), betax1)
                mstore(add(_pPairing, 288), betax2)
                mstore(add(_pPairing, 320), betay1)
                mstore(add(_pPairing, 352), betay2)

                // vk_x
                mstore(add(_pPairing, 384), mload(add(pMem, pVk)))
                mstore(add(_pPairing, 416), mload(add(pMem, add(pVk, 32))))


                // gamma2
                mstore(add(_pPairing, 448), gammax1)
                mstore(add(_pPairing, 480), gammax2)
                mstore(add(_pPairing, 512), gammay1)
                mstore(add(_pPairing, 544), gammay2)

                // C
                mstore(add(_pPairing, 576), calldataload(pC))
                mstore(add(_pPairing, 608), calldataload(add(pC, 32)))

                // delta2
                mstore(add(_pPairing, 640), deltax1)
                mstore(add(_pPairing, 672), deltax2)
                mstore(add(_pPairing, 704), deltay1)
                mstore(add(_pPairing, 736), deltay2)


                let success := staticcall(sub(gas(), 2000), 8, _pPairing, 768, _pPairing, 0x20)

                isOk := and(success, mload(_pPairing))
            }

            let pMem := mload(0x40)
            mstore(0x40, add(pMem, pLastMem))

            // Validate that all evaluations ∈ F
            
            checkField(calldataload(add(_pubSignals, 0)))
            
            checkField(calldataload(add(_pubSignals, 32)))
            
            checkField(calldataload(add(_pubSignals, 64)))
            
            checkField(calldataload(add(_pubSignals, 96)))
            
            checkField(calldataload(add(_pubSignals, 128)))
            
            checkField(calldataload(add(_pubSignals, 160)))
            
            checkField(calldataload(add(_pubSignals, 192)))
            
            checkField(calldataload(add(_pubSignals, 224)))
            
            checkField(calldataload(add(_pubSignals, 256)))
            
            checkField(calldataload(add(_pubSignals, 288)))
            
            checkField(calldataload(add(_pubSignals, 320)))
            
            checkField(calldataload(add(_pubSignals, 352)))
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
