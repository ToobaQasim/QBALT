'use strict';

const { Contract } = require('fabric-contract-api');
const IomtContract = require('./lib/iomtContract');

module.exports.IomtContract = IomtContract;
module.exports.contracts = [IomtContract];
