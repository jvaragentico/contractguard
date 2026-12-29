// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../src/Vaults.sol";

interface Vm {
    function prank(address) external;
}

contract MockToken {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amt) external { balanceOf[to] += amt; }
    function transfer(address to, uint256 amt) external returns (bool) {
        balanceOf[msg.sender] -= amt; balanceOf[to] += amt; return true;
    }
    function transferFrom(address from, address to, uint256 amt) external returns (bool) {
        balanceOf[from] -= amt; balanceOf[to] += amt; return true;
    }
}

contract VaultRegression {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant VICTIM = address(0xBEEF);

    function testVulnerableFirstDepositorZeroShares() public {
        MockToken t = new MockToken();
        VulnerableVault v = new VulnerableVault(address(t));
        t.mint(address(this), 1);
        v.deposit(1);                       // attacker owns 1 share
        t.mint(address(v), 1000 ether);     // donation inflates assets
        t.mint(VICTIM, 1000 ether);
        vm.prank(VICTIM);
        uint256 minted = v.deposit(1000 ether);
        require(minted == 0, "vulnerable vault must mint 0 shares");
    }

    function testFixedFirstDepositorGetsShares() public {
        MockToken t = new MockToken();
        FixedVault v = new FixedVault(address(t));
        t.mint(address(this), 1);
        v.deposit(1);
        t.mint(address(v), 1000 ether);
        t.mint(VICTIM, 1000 ether);
        vm.prank(VICTIM);
        uint256 minted = v.deposit(1000 ether);
        require(minted > 0, "fixed vault must mint >0 shares");
    }
}
