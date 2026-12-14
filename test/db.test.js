'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const Redis = require('ioredis');
const { MongoClient, MongoParseError } = require('mongodb');

process.env.DISABLE_WILD_CONFIG = 'true';

const db = require('../lib/db');

async function connectAndCaptureUris(t, mongo) {
    // Run the real driver parser without opening MongoDB sockets.
    const connect = t.mock.method(MongoClient, 'connect', async url => new MongoClient(url));
    // Keep WildDuck's attachment lock subscribers from opening Redis sockets.
    t.mock.method(Redis.prototype, 'subscribe', async () => 1);
    const connection = await db.connect({ mongo, redis: { lazyConnect: true } });
    t.after(() => connection.close());

    return connect.mock.calls.map(call => call.arguments[0]);
}

test('strips legacy options from all configured MongoDB URIs before connecting', async t => {
    const uris = await connectAndCaptureUris(t, {
        url: 'mongodb://user:p%40ss@host1:27017,host2:27017/wildduck?useNewUrlParser=true&replicaSet=rs&USEUNIFIEDTOPOLOGY=false&readPreferenceTags=dc%3Aus&readPreferenceTags=dc%3Aeu',
        gridfs: 'mongodb+srv://cluster.example.com/attachments?authSource=admin&%6beepAlive=true',
        users: 'mongodb://localhost/users?keepAlive=false&KeepAlive=true',
        sender: 'mongodb://localhost/sender?useUnifiedTopology=true&appName=keepAlive'
    });

    assert.deepEqual(uris, [
        'mongodb://user:p%40ss@host1:27017,host2:27017/wildduck?replicaSet=rs&readPreferenceTags=dc%3Aus&readPreferenceTags=dc%3Aeu',
        'mongodb+srv://cluster.example.com/attachments?authSource=admin',
        'mongodb://localhost/users',
        'mongodb://localhost/sender?appName=keepAlive'
    ]);
});

const plainUri = 'mongodb://127.0.0.1:27017/wildduck';
const cleanSrvUri = 'mongodb+srv://cluster.example.com/wildduck?authSource=admin&appName=keepAlive%20example';
const uriCases = [
    ['keeps a standalone URI without a query', plainUri, plainUri],
    ['keeps the original option encoding on an SRV URI without legacy keys', cleanSrvUri, cleanSrvUri],
    [
        'strips legacy keys at the beginning, middle, and end of the query',
        'mongodb://localhost/wildduck?keepAlive=false&authSource=admin&useNewUrlParser=true&retryWrites=false&useUnifiedTopology=true',
        'mongodb://localhost/wildduck?authSource=admin&retryWrites=false'
    ],
    [
        'strips legacy keys with empty or omitted values',
        'mongodb://localhost/wildduck?keepAlive&useNewUrlParser=&USEUNIFIEDTOPOLOGY&tls=true',
        'mongodb://localhost/wildduck?tls=true'
    ],
    [
        'drops the query when the only option is legacy and the URI has no database path',
        'mongodb://localhost:27017?keepAlive=true',
        'mongodb://localhost:27017'
    ],
    [
        'preserves IPv6 hosts and escaped credentials',
        'mongodb://useNewUrlParser:p%3FkeepAlive%3Dtrue%40ss@[::1]:27017/wildduck?useUnifiedTopology=true&authSource=admin',
        'mongodb://useNewUrlParser:p%3FkeepAlive%3Dtrue%40ss@[::1]:27017/wildduck?authSource=admin'
    ],
    [
        'preserves an encoded Unix socket path',
        'mongodb://%2Ftmp%2Fmongodb-27017.sock/wildduck?keepAlive=true&directConnection=true',
        'mongodb://%2Ftmp%2Fmongodb-27017.sock/wildduck?directConnection=true'
    ],
    [
        'preserves delimiters and legacy-looking text in supported option values',
        'mongodb://localhost/wildduck?appName=duck?tag%26keepAlive%3Dtrue%23v7&keepAlive=true',
        'mongodb://localhost/wildduck?appName=duck%3Ftag%26keepAlive%3Dtrue%23v7'
    ]
];

for (const [description, url, expected] of uriCases) {
    test(description, async t => {
        assert.deepEqual(await connectAndCaptureUris(t, { url }), [expected]);
    });
}

test('leaves similarly named unsupported options for MongoDB to reject', async t => {
    t.mock.method(MongoClient, 'connect', async url => {
        assert.equal(url, 'mongodb://localhost/wildduck?keepAliveExtra=true');
        return new MongoClient(url);
    });

    await assert.rejects(
        db.connect({ mongo: { url: 'mongodb://localhost/wildduck?keepAlive=true&keepAliveExtra=true' } }),
        MongoParseError
    );
});

test('reuses the primary client for database names and closes all connected clients', async t => {
    const connect = t.mock.method(MongoClient, 'connect', async url => new MongoClient(url));
    const close = t.mock.method(MongoClient.prototype, 'close', async () => {});
    t.mock.method(Redis.prototype, 'subscribe', async () => 1);

    const connection = await db.connect({
        mongo: { url: plainUri, gridfs: 'attachments', sender: 'mongodb://localhost/outbound' },
        redis: { lazyConnect: true }
    });

    try {
        assert.equal(connect.mock.callCount(), 2);
        assert.equal(connection.database.databaseName, 'wildduck');
        assert.equal(connection.gridfs.databaseName, 'attachments');
        assert.equal(connection.gridfs.client, connection.database.client);
        assert.equal(connection.users, connection.database);
        assert.equal(connection.senderDb.databaseName, 'outbound');
    } finally {
        await connection.close();
    }

    assert.equal(close.mock.callCount(), 2);
});

test('closes the primary client when a secondary connection fails', async t => {
    const failure = new Error('Secondary database unavailable');
    const primary = new MongoClient(plainUri);
    t.mock.method(MongoClient, 'connect', async url => {
        if (url === plainUri) {
            return primary;
        }
        throw failure;
    });
    const close = t.mock.method(primary, 'close', async () => {});

    await assert.rejects(db.connect({ mongo: { url: plainUri, users: 'mongodb://localhost/users' } }), failure);
    assert.equal(close.mock.callCount(), 1);
});
