// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title ContractGuard Atomic Flash Executor
/// @notice Owner-controlled executor for finding-driven transactions and Aave V3
///         flashLoanSimple callbacks. Deployed per chain by ContractGuard.
interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
}

interface IAavePool {
    function flashLoanSimple(
        address receiverAddress,
        address asset,
        uint256 amount,
        bytes calldata params,
        uint16 referralCode
    ) external;
}

contract AtomicFlashExecutor {
    address public owner;
    address public activePool;

    event Executed(address indexed target, uint256 value, bytes data);
    event FlashExecuted(address indexed pool, address indexed asset, uint256 amount, uint256 profit);

    modifier onlyOwner() {
        require(msg.sender == owner, "AtomicFlashExecutor::NOT_OWNER");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {}

    /// @notice Execute one call as the contract. Value is forwarded from msg.value.
    function execute(address target, uint256 value, bytes calldata data)
        external
        payable
        onlyOwner
        returns (bytes memory)
    {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        emit Executed(target, value, data);
        return ret;
    }

    /// @notice Execute a sequence of calls atomically. Values are paid from this contract's balance.
    function executeBatch(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas
    ) external payable onlyOwner {
        require(
            targets.length == values.length && targets.length == datas.length,
            "AtomicFlashExecutor::LEN"
        );
        for (uint256 i = 0; i < targets.length; i++) {
            (bool ok, bytes memory ret) = targets[i].call{value: values[i]}(datas[i]);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
    }

    /// @notice Borrow asset via Aave V3 flashLoanSimple and run `targets` in the callback.
    /// @dev Callback must leave at least amount + premium of `asset` in this contract for repayment.
    function flashExecute(
        address pool,
        address asset,
        uint256 amount,
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas
    ) external onlyOwner returns (uint256 profit) {
        activePool = pool;
        uint256 balBefore = IERC20(asset).balanceOf(address(this));
        IAavePool(pool).flashLoanSimple(
            address(this),
            asset,
            amount,
            abi.encode(targets, values, datas),
            0
        );
        activePool = address(0);
        uint256 balAfter = IERC20(asset).balanceOf(address(this));
        profit = balAfter > balBefore ? balAfter - balBefore : 0;
        emit FlashExecuted(pool, asset, amount, profit);
    }

    /// @notice Aave V3 flash loan callback.
    function executeOperation(
        address asset,
        uint256 amount,
        uint256 premium,
        address,
        bytes calldata params
    ) external returns (bool) {
        require(msg.sender == activePool, "AtomicFlashExecutor::BAD_POOL");
        (address[] memory targets, uint256[] memory values, bytes[] memory datas) = abi.decode(
            params,
            (address[], uint256[], bytes[])
        );
        require(
            targets.length == values.length && targets.length == datas.length,
            "AtomicFlashExecutor::LEN"
        );
        for (uint256 i = 0; i < targets.length; i++) {
            (bool ok, bytes memory ret) = targets[i].call{value: values[i]}(datas[i]);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
        IERC20(asset).approve(msg.sender, amount + premium);
        return true;
    }

    /// @notice Withdraw a token (or native ETH with token == address(0)) back to the owner.
    function withdraw(address token, uint256 amount) external onlyOwner {
        if (token == address(0)) {
            (bool ok, ) = payable(owner).call{value: amount}("");
            require(ok, "AtomicFlashExecutor::ETH_TRANSFER");
        } else {
            require(IERC20(token).transfer(owner, amount), "AtomicFlashExecutor::TRANSFER");
        }
    }

    /// @notice Sweep full token balance (or ETH) to owner.
    function sweep(address token) external onlyOwner returns (uint256 amount) {
        if (token == address(0)) {
            amount = address(this).balance;
            (bool ok, ) = payable(owner).call{value: amount}("");
            require(ok, "AtomicFlashExecutor::ETH_TRANSFER");
        } else {
            amount = IERC20(token).balanceOf(address(this));
            require(IERC20(token).transfer(owner, amount), "AtomicFlashExecutor::TRANSFER");
        }
    }
}
