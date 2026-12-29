// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Like {
    function balanceOf(address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
    function transferFrom(address, address, uint256) external returns (bool);
}

/// Deliberately vulnerable ERC-4626-style share vault: first depositor can donate
/// assets and make the next deposit round down to zero shares.
contract VulnerableVault {
    IERC20Like public asset;
    mapping(address => uint256) public shares;
    uint256 public totalShares;

    constructor(address _asset) {
        asset = IERC20Like(_asset);
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    function deposit(uint256 amount) external returns (uint256 minted) {
        uint256 assetsBefore = totalAssets();
        require(asset.transferFrom(msg.sender, address(this), amount), "transfer");
        if (totalShares == 0) {
            minted = amount;
        } else {
            minted = amount * totalShares / assetsBefore;
        }
        shares[msg.sender] += minted;
        totalShares += minted;
    }

    function redeem(uint256 sh) external returns (uint256 assets) {
        require(totalShares > 0, "no shares");
        assets = sh * totalAssets() / totalShares;
        shares[msg.sender] -= sh;
        totalShares -= sh;
        require(asset.transfer(msg.sender, assets), "transfer");
    }
}

/// Patched copy: virtual shares/assets offset (OpenZeppelin ERC-4626 style).
contract FixedVault {
    IERC20Like public asset;
    mapping(address => uint256) public shares;
    uint256 public totalShares;

    constructor(address _asset) {
        asset = IERC20Like(_asset);
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    function deposit(uint256 amount) external returns (uint256 minted) {
        uint256 assetsBefore = totalAssets();
        require(asset.transferFrom(msg.sender, address(this), amount), "transfer");
        minted = amount * (totalShares + 1) / (assetsBefore + 1);
        shares[msg.sender] += minted;
        totalShares += minted;
    }

    function redeem(uint256 sh) external returns (uint256 assets) {
        require(totalShares > 0, "no shares");
        assets = sh * (totalAssets() + 1) / (totalShares + 1);
        shares[msg.sender] -= sh;
        totalShares -= sh;
        require(asset.transfer(msg.sender, assets), "transfer");
    }
}
