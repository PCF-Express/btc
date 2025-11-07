/**
 * Wallet System - Integrated Crypto Wallet Management
 * Supports: BTC, ETH, JOE, ADA, SOL
 * Features: Address validation, transaction simulation, fee calculation, history
 */

class WalletSystem {
  constructor() {
    this.supportedCryptos = ['BTC', 'ETH', 'JOE', 'ADA', 'SOL'];
    this.transactionHistory = this.loadHistory();
    this.fees = {
      BTC: { min: 0.00001, avg: 0.0001, fast: 0.0005 },
      ETH: { min: 0.001, avg: 0.005, fast: 0.01 },
      JOE: { min: 0.1, avg: 0.5, fast: 1.0 },
      ADA: { min: 0.17, avg: 0.17, fast: 0.17 },
      SOL: { min: 0.000005, avg: 0.00001, fast: 0.00005 }
    };
  }

  /**
   * Validate cryptocurrency address
   * @param {string} address - Crypto address to validate
   * @param {string} crypto - Cryptocurrency type (BTC, ETH, JOE, ADA, SOL)
   * @returns {object} - Validation result with status and message
   */
  validateAddress(address, crypto) {
    if (!address || typeof address !== 'string') {
      return { valid: false, message: 'Adresse invalide' };
    }

    const validators = {
      BTC: this.validateBitcoinAddress.bind(this),
      ETH: this.validateEthereumAddress.bind(this),
      JOE: this.validateEthereumAddress.bind(this), // JOE uses Ethereum format
      ADA: this.validateCardanoAddress.bind(this),
      SOL: this.validateSolanaAddress.bind(this)
    };

    const validator = validators[crypto];
    if (!validator) {
      return { valid: false, message: 'Crypto non supportée' };
    }

    return validator(address);
  }

  /**
   * Validate Bitcoin address (Legacy, SegWit, Native SegWit)
   */
  validateBitcoinAddress(address) {
    // Legacy (P2PKH): starts with 1
    const legacyRegex = /^[1][a-km-zA-HJ-NP-Z1-9]{25,34}$/;
    // SegWit (P2SH): starts with 3
    const segwitRegex = /^[3][a-km-zA-HJ-NP-Z1-9]{25,34}$/;
    // Native SegWit (Bech32): starts with bc1
    const bech32Regex = /^(bc1)[a-z0-9]{39,87}$/;

    if (legacyRegex.test(address)) {
      return { valid: true, message: 'Adresse Bitcoin Legacy valide', type: 'Legacy' };
    }
    if (segwitRegex.test(address)) {
      return { valid: true, message: 'Adresse Bitcoin SegWit valide', type: 'SegWit' };
    }
    if (bech32Regex.test(address)) {
      return { valid: true, message: 'Adresse Bitcoin Native SegWit valide', type: 'Bech32' };
    }

    return { valid: false, message: 'Adresse Bitcoin invalide' };
  }

  /**
   * Validate Ethereum address (also works for JOE on Avalanche C-Chain)
   */
  validateEthereumAddress(address) {
    // Ethereum address: 0x followed by 40 hexadecimal characters
    const ethRegex = /^0x[a-fA-F0-9]{40}$/;

    if (ethRegex.test(address)) {
      return { valid: true, message: 'Adresse Ethereum/JOE valide', type: 'ERC-20' };
    }

    return { valid: false, message: 'Adresse Ethereum/JOE invalide' };
  }

  /**
   * Validate Cardano address (Shelley era)
   */
  validateCardanoAddress(address) {
    // Cardano Shelley: starts with addr1
    const shelleyRegex = /^addr1[a-z0-9]{98}$/;
    // Cardano Byron: starts with Ae2 or DdzFF
    const byronRegex = /^(Ae2|DdzFF)[a-zA-Z0-9]{50,}$/;

    if (shelleyRegex.test(address)) {
      return { valid: true, message: 'Adresse Cardano Shelley valide', type: 'Shelley' };
    }
    if (byronRegex.test(address)) {
      return { valid: true, message: 'Adresse Cardano Byron valide', type: 'Byron' };
    }

    return { valid: false, message: 'Adresse Cardano invalide' };
  }

  /**
   * Validate Solana address
   */
  validateSolanaAddress(address) {
    // Solana address: base58 encoded, 32-44 characters
    const solanaRegex = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

    if (solanaRegex.test(address)) {
      // Additional check: should not contain 0, O, I, l
      if (!/[0OIl]/.test(address)) {
        return { valid: true, message: 'Adresse Solana valide', type: 'Base58' };
      }
    }

    return { valid: false, message: 'Adresse Solana invalide' };
  }

  /**
   * Calculate transaction fee
   * @param {string} crypto - Cryptocurrency type
   * @param {number} amount - Transaction amount
   * @param {string} speed - Transaction speed (min, avg, fast)
   * @returns {object} - Fee calculation result
   */
  calculateFee(crypto, amount, speed = 'avg') {
    if (!this.fees[crypto]) {
      return { error: 'Crypto non supportée' };
    }

    const fee = this.fees[crypto][speed];
    const total = parseFloat(amount) + fee;

    return {
      crypto,
      amount: parseFloat(amount),
      fee,
      total,
      speed,
      estimatedTime: this.getEstimatedTime(speed)
    };
  }

  /**
   * Get estimated transaction time
   */
  getEstimatedTime(speed) {
    const times = {
      min: '30-60 minutes',
      avg: '10-20 minutes',
      fast: '2-5 minutes'
    };
    return times[speed] || times.avg;
  }

  /**
   * Simulate transaction
   * @param {object} txData - Transaction data
   * @returns {object} - Transaction result
   */
  simulateTransaction(txData) {
    const { from, to, amount, crypto, speed = 'avg' } = txData;

    // Validate addresses
    const fromValidation = this.validateAddress(from, crypto);
    const toValidation = this.validateAddress(to, crypto);

    if (!fromValidation.valid) {
      return { success: false, error: `Adresse source: ${fromValidation.message}` };
    }

    if (!toValidation.valid) {
      return { success: false, error: `Adresse destination: ${toValidation.message}` };
    }

    // Calculate fees
    const feeCalc = this.calculateFee(crypto, amount, speed);

    // Create transaction
    const transaction = {
      id: this.generateTxId(),
      from,
      to,
      amount: feeCalc.amount,
      fee: feeCalc.fee,
      total: feeCalc.total,
      crypto,
      speed,
      status: 'pending',
      timestamp: new Date().toISOString(),
      estimatedTime: feeCalc.estimatedTime
    };

    // Save to history
    this.addToHistory(transaction);

    return {
      success: true,
      transaction,
      message: 'Transaction simulée avec succès'
    };
  }

  /**
   * Generate transaction ID
   */
  generateTxId() {
    return 'tx_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9);
  }

  /**
   * Add transaction to history
   */
  addToHistory(transaction) {
    this.transactionHistory.unshift(transaction);
    // Keep only last 100 transactions
    if (this.transactionHistory.length > 100) {
      this.transactionHistory = this.transactionHistory.slice(0, 100);
    }
    this.saveHistory();
  }

  /**
   * Get transaction history
   * @param {string} crypto - Filter by crypto (optional)
   * @param {number} limit - Limit results (optional)
   */
  getHistory(crypto = null, limit = 50) {
    let history = this.transactionHistory;

    if (crypto) {
      history = history.filter(tx => tx.crypto === crypto);
    }

    return history.slice(0, limit);
  }

  /**
   * Get transaction by ID
   */
  getTransaction(txId) {
    return this.transactionHistory.find(tx => tx.id === txId);
  }

  /**
   * Update transaction status
   */
  updateTransactionStatus(txId, status) {
    const tx = this.getTransaction(txId);
    if (tx) {
      tx.status = status;
      tx.updatedAt = new Date().toISOString();
      this.saveHistory();
      return { success: true, transaction: tx };
    }
    return { success: false, error: 'Transaction non trouvée' };
  }

  /**
   * Load history from localStorage
   */
  loadHistory() {
    try {
      const stored = localStorage.getItem('wallet_transaction_history');
      return stored ? JSON.parse(stored) : [];
    } catch (error) {
      console.error('Error loading history:', error);
      return [];
    }
  }

  /**
   * Save history to localStorage
   */
  saveHistory() {
    try {
      localStorage.setItem('wallet_transaction_history', JSON.stringify(this.transactionHistory));
    } catch (error) {
      console.error('Error saving history:', error);
    }
  }

  /**
   * Clear transaction history
   */
  clearHistory() {
    this.transactionHistory = [];
    this.saveHistory();
    return { success: true, message: 'Historique effacé' };
  }

  /**
   * Get wallet statistics
   */
  getStatistics() {
    const stats = {
      total: this.transactionHistory.length,
      byStatus: {},
      byCrypto: {},
      totalVolume: {}
    };

    this.transactionHistory.forEach(tx => {
      // Count by status
      stats.byStatus[tx.status] = (stats.byStatus[tx.status] || 0) + 1;

      // Count by crypto
      stats.byCrypto[tx.crypto] = (stats.byCrypto[tx.crypto] || 0) + 1;

      // Calculate volume
      stats.totalVolume[tx.crypto] = (stats.totalVolume[tx.crypto] || 0) + tx.amount;
    });

    return stats;
  }

  /**
   * Generate QR code data URL for address
   */
  generateQRCode(address, crypto) {
    // Simple QR code generation using data URL
    // In production, use a proper QR code library
    const qrData = `${crypto}:${address}`;
    return {
      data: qrData,
      url: `https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=${encodeURIComponent(qrData)}`
    };
  }

  /**
   * Export transaction history as JSON
   */
  exportHistory() {
    const data = {
      exported: new Date().toISOString(),
      transactions: this.transactionHistory,
      statistics: this.getStatistics()
    };

    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    
    return {
      blob,
      url,
      filename: `wallet-history-${Date.now()}.json`
    };
  }
}

// Export for use in browser
if (typeof window !== 'undefined') {
  window.WalletSystem = WalletSystem;
}

// Export for Node.js
if (typeof module !== 'undefined' && module.exports) {
  module.exports = WalletSystem;
}
